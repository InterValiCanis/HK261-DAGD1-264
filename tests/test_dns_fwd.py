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
