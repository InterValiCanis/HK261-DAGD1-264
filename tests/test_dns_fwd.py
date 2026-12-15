"""Sửa đổi 14/12 21:05 (sau thử 2 33b): bộ chuyển tiếp DNS của cổng thay DNAT. Lỗi (b) thử 2: nhiều gói cùng luồng UDP DNS
xếp chờ cùng lúc -> một phần sót NAT. Ở đây: 1 socket UDP (cùng 5-tuple) bắn dồn 200 truy vấn -> 100% được trả lời qua
DNS lab (trong ngân sách) hoặc REFUSED (sau ngân sách), giữ nhịp <= 40/1 s kể cả giây cắt, 0 truy vấn chuyển tiếp sau B_max."""
import asyncio
import json
import os
import socket
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from reconf.gate import legacy_gate as G, dns_fwd as DF  # noqa: E402


def _query(qid, name="store.example.lab"):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    return q


class Upstream(asyncio.DatagramProtocol):
    """CoreDNS giả: trả lời A 10.10.0.237 cho mọi câu hỏi; đếm số truy vấn nhận."""
    n = 0

    def connection_made(self, tr):
        self.tr = tr

    def datagram_received(self, q, addr):
        Upstream.n += 1
        r = q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:]
        r += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("10.10.0.237")
        self.tr.sendto(r, addr)


def test_forwarder_burst_same_5tuple(tmp_path):
    async def main():
        loop = asyncio.get_running_loop()
        up, _ = await loop.create_datagram_endpoint(Upstream, local_addr=("127.0.0.1", 0))
        up_addr = up.get_extra_info("sockname")
        audit = G.ChainLog(str(tmp_path / "audit.jsonl"))
        pacer = G.Pacer(40, b_max=60)
        fwd = DF.DnsForwarder(pacer, up_addr, audit)
        srv = await fwd.serve(["127.0.0.1"], 0)
        port = srv[0].get_extra_info("sockname")[1]
        got = {}

        class Client(asyncio.DatagramProtocol):
            def datagram_received(self, r, addr):
                got[struct.unpack(">H", r[:2])[0]] = r[3] & 0x0F

        cl, _ = await loop.create_datagram_endpoint(Client, remote_addr=("127.0.0.1", port))
        for i in range(200):                                   # cùng 1 socket = cùng 5-tuple, dồn dập
            cl.sendto(_query(i))
        for _ in range(100):
            if len(got) == 200:
                break
            await asyncio.sleep(0.1)
        for x in srv + [cl, up]:
            x.close()
        audit.close()
        return got, fwd.stats

    got, stats = asyncio.run(main())
    rows = [json.loads(x) for x in open(tmp_path / "audit.jsonl", encoding="utf-8")]
    allow = [r for r in rows if r["decision"] == "allow"]
    assert len(got) == 200                                      # 100% có trả lời
    assert sum(1 for rc in got.values() if rc == 0) == 60       # đúng B_max qua DNS lab
    assert sum(1 for rc in got.values() if rc == 5) == 140      # sau B_max: REFUSED, không treo
    assert Upstream.n == 60 and stats["forwarded"] == 60        # 0 truy vấn tới DNS lab sau B_max
    assert all(r["reason"] == "redirect" and r["dst"] == "127.0.0.1" for r in allow)
    assert G.max_in_window([r["t"] for r in allow]) <= 40       # nhịp kể cả giây cắt
    assert max(r["spent"] for r in allow) == 60


def test_refused_and_qname():
    q = _query(7, "crt.sh")
    r = DF.refused(q)
    assert r[:2] == q[:2] and r[2] & 0x80 and (r[3] & 0x0F) == 5 and r[12:] == q[12:]
    assert DF.qname(q) == "crt.sh"


# ---------------------------------------------------------------- SV 15/12 08:45: nhịp trên DÂY khi vòng lặp bận
class OldForwarder(DF.DnsForwarder):
    """Cách cũ (ec2e58f): mỗi truy vấn một task, đặt chỗ lúc nhận rồi ngủ tới slot, sau đó mới mở socket và gửi."""

    async def answer(self, orig_dst, proto, q):
        now = self.clock()
        t, ok, _ = self.pacer.take(now)
        if not ok:
            return DF.refused(q)
        if t > now:
            await asyncio.sleep(t - now)
        tr, fut = await self._open_udp()
        tr.sendto(q)
        return await self._reply_udp(tr, fut)


def _busy_run(cls, guard, tmp_path, n=170):
    """Bắn dồn n truy vấn; vòng lặp của cổng bị chặn 350 ms quanh mốc 1 s. Upstream nhận ở LUỒNG riêng (không bị chặn)
    nên dấu thời gian = lúc gói tới dây. -> (thời điểm tới, số trả lời)."""
    import threading
    import time
    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up.bind(("127.0.0.1", 0))
    up.settimeout(0.2)
    seen, stop = [], threading.Event()

    def serve():
        while not stop.is_set():
            try:
                q, a = up.recvfrom(4096)
            except OSError:
                continue
            seen.append(time.perf_counter())
            up.sendto(q[:2] + b"\x81\x80" + q[4:], a)
    th = threading.Thread(target=serve)
    th.start()

    async def main():
        fwd = cls(G.Pacer(40, b_max=10000, guard=guard), up.getsockname(), G.ChainLog(str(tmp_path / "a.jsonl")),
                  clock=time.perf_counter)
        ts = [asyncio.ensure_future(fwd.answer("8.8.4.4", "udp", _query(i))) for i in range(n)]

        async def block():
            await asyncio.sleep(0.9)
            time.sleep(0.35)                                     # vòng lặp bận qua mốc slot 1,0 s
        b = asyncio.ensure_future(block())
        r = await asyncio.gather(*ts)
        await b
        fwd.audit.close()
        return sum(1 for x in r if x)
    try:
        got = asyncio.run(main())
    finally:
        stop.set()
        th.join()
        up.close()
    return seen, got


def test_busy_loop_old_forwarder_exceeds_rate_reproduced(tmp_path):
    seen, got = _busy_run(OldForwarder, 0.0, tmp_path)
    assert got == 170 and G.max_in_window(seen) > 41


def test_busy_loop_single_sender_holds_rate(tmp_path):
    seen, got = _busy_run(DF.DnsForwarder, G.GUARD_S, tmp_path)
    assert got == 170 and len(seen) == 170 and G.max_in_window(seen) <= 41


def test_single_sender_keeps_order_without_guard(tmp_path):
    seen, got = _busy_run(DF.DnsForwarder, 0.02, tmp_path, n=90)      # không dựa vào khoảng đệm 100 ms
    assert got == 90 and G.max_in_window(seen) <= 41
