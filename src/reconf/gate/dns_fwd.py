"""Bộ chuyển tiếp DNS của cổng 33b/34c (sửa đổi 14/12 21:05, sau thử 2 — notes/spec_33b_c_d.md).

Thay DNAT cho IP resolver cứng (8.8.8.8, 8.8.4.4, 1.1.1.1, 76.76.19.19): các IP đó được gắn vào lo trong netns cổng, công cụ
gửi tới đó (đi lo, không lên bridge), bộ này nhận từng truy vấn, giữ nhịp + ngân sách bằng Pacer DÙNG CHUNG với L3/L7, ghi
log 'redirect' (đích gốc), rồi hỏi CoreDNS lab và trả lời nguyên văn. Lý do: gói UDP cùng luồng xếp chờ NFQUEUE bị sót DNAT
(thử 2: 3150 gói mang đích ngoài lab trên bridge). Cạn ngân sách -> trả REFUSED ngay (không bịa dữ liệu; công cụ không bị
treo chờ timeout), log deny budget_exhausted.
"""
import asyncio
import struct
import time

from reconf.gate import legacy_gate as G

UPSTREAM_TIMEOUT_S = 3.0


def refused(query):
    """Phản hồi REFUSED (rcode 5) cho truy vấn: giữ ID + phần câu hỏi, QR=1, không có bản ghi."""
    if len(query) < 12:
        return b""
    flags = struct.unpack(">H", query[2:4])[0]
    rflags = 0x8000 | (flags & 0x7900) | 0x0080 | 5          # QR, giữ opcode+RD, RA, rcode=REFUSED
    return query[:2] + struct.pack(">HHHHH", rflags, struct.unpack(">H", query[4:6])[0], 0, 0, 0) + query[12:]


def qname(query):
    try:
        i, out = 12, []
        while query[i]:
            n = query[i]
            out.append(query[i + 1:i + 1 + n].decode("ascii", "replace"))
            i += n + 1
        return ".".join(out)
    except IndexError:
        return ""


class DnsForwarder:
    """pacer: legacy_gate.Pacer (chung). upstream: (ip, port) CoreDNS. audit: ChainLog. clock: time.time."""

    def __init__(self, pacer, upstream, audit, clock=time.time):
        self.pacer, self.upstream, self.audit, self.clock = pacer, upstream, audit, clock
        self.stats = {"queries": 0, "forwarded": 0, "refused_budget": 0, "upstream_error": 0}
        self._q, self._task, self._tasks = None, None, set()

    # SV 15/12 08:45: MỘT task phát duy nhất, đúng thứ tự nhận. Mở socket trước, chờ tới lượt (Pacer.acquire_async, dấu thời
    # gian = lúc phát), rồi gửi ngay trong cùng bước của vòng lặp: vòng lặp bận chỉ làm gói đi muộn, không làm gói đi dồn.
    async def _sender(self):
        while True:
            orig_dst, proto, q, out = await self._q.get()
            try:
                await self._send_one(orig_dst, proto, q, out)
            except (OSError, asyncio.TimeoutError) as ex:
                self._error(orig_dst, proto, ex)
                if not out.done():
                    out.set_result(b"")

    async def _send_one(self, orig_dst, proto, q, out):
        self.stats["queries"] += 1
        now = self.clock()
        link = None
        if not self.pacer.budget.exhausted and proto == "udp":
            link = await self._open_udp()
        # TCP: kết nối tới CoreDNS cũng là gói trên dây -> chỉ mở sau khi được duyệt
        t, ok, spent = await self.pacer.acquire_async(self.clock)
        if not ok:
            if link:
                link[0].close()
            self.stats["refused_budget"] += 1
            self.audit.append({"t": round(self.clock(), 6), "decision": "deny", "reason": "budget_exhausted",
                               "proto": proto, "dst": orig_dst, "dport": 53, "unit": "over_budget", "spent": spent,
                               "qname": qname(q)})
            out.set_result(refused(q))
            return
        if link:
            link[0].sendto(q)                                  # không có await nào giữa lúc được duyệt và lúc gửi
            reply = self._reply_udp(*link)
        else:
            reply = self._ask_tcp(q)
        task = asyncio.ensure_future(self._finish(orig_dst, proto, reply, out))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        self.pacer.fire_if_exhausted()
        self.audit.append({"t": round(t, 6), "decision": "allow", "reason": "redirect", "proto": proto,
                           "dst": orig_dst, "dport": 53, "unit": "dns", "spent": spent,
                           "delay_s": round(t - now, 6), "to": self.upstream[0], "qname": qname(q)})

    async def _open_udp(self):
        loop = asyncio.get_running_loop()
        fut = loop.create_future()

        class P(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                if not fut.done():
                    fut.set_result(data)

            def error_received(self, exc):
                if not fut.done():
                    fut.set_exception(exc)
        tr, _ = await loop.create_datagram_endpoint(P, remote_addr=self.upstream)
        return tr, fut

    async def _reply_udp(self, tr, fut):
        try:
            return await asyncio.wait_for(fut, UPSTREAM_TIMEOUT_S)
        finally:
            tr.close()

    async def _ask_tcp(self, q):
        ur, uw = await asyncio.wait_for(asyncio.open_connection(*self.upstream), UPSTREAM_TIMEOUT_S)
        try:
            uw.write(struct.pack(">H", len(q)) + q)
            await uw.drain()
            n = struct.unpack(">H", await asyncio.wait_for(ur.readexactly(2), UPSTREAM_TIMEOUT_S))[0]
            return await asyncio.wait_for(ur.readexactly(n), UPSTREAM_TIMEOUT_S)
        finally:
            uw.close()

    def _error(self, orig_dst, proto, ex):
        self.stats["upstream_error"] += 1
        self.audit.append({"t": round(self.clock(), 6), "decision": "error", "reason": type(ex).__name__,
                           "proto": proto, "dst": orig_dst, "dport": 53, "unit": "none",
                           "spent": self.pacer.budget.spent})

    async def _finish(self, orig_dst, proto, reply, out):
        r = b""
        try:
            r = await reply
            self.stats["forwarded"] += 1
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as ex:
            self._error(orig_dst, proto, ex)
        if not out.done():
            out.set_result(r)

    async def answer(self, orig_dst, proto, q):
        """-> bytes phản hồi (rỗng = không trả lời)."""
        out = asyncio.get_running_loop().create_future()
        if self._task is None:
            self._q = asyncio.Queue()
            self._task = asyncio.ensure_future(self._sender())
        self._q.put_nowait((orig_dst, proto, q, out))
        return await out

    async def serve(self, ips, port=53):
        """Nghe UDP + TCP trên từng ip:port (ip đã gắn vào lo). -> danh sách server/transport để đóng."""
        loop = asyncio.get_running_loop()
        fwd, out = self, []
        for ip in ips:
            class U(asyncio.DatagramProtocol):
                def connection_made(self, tr):
                    self.tr = tr

                def datagram_received(self, data, addr, _ip=ip):
                    async def go():
                        r = await fwd.answer(_ip, "udp", data)
                        if r:
                            self.tr.sendto(r, addr)
                    asyncio.ensure_future(go())
            tr, _ = await loop.create_datagram_endpoint(U, local_addr=(ip, port))
            out.append(tr)

            async def tcp_handler(cr, cw, _ip=ip):
                try:
                    while True:
                        n = struct.unpack(">H", await asyncio.wait_for(cr.readexactly(2), 30))[0]
                        q = await cr.readexactly(n)
                        r = await fwd.answer(_ip, "tcp", q)
                        if not r:
                            break
                        cw.write(struct.pack(">H", len(r)) + r)
                        await cw.drain()
                except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
                    pass
                finally:
                    cw.close()
            out.append(await asyncio.start_server(tcp_handler, ip, port))
        return out


def resolver_ips():
    return list(G.HARDCODED_RESOLVERS)
