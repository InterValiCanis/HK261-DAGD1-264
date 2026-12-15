"""TASK 33b Phương án B (QĐ SV 14/12 ~12:10): cổng L7 — chấm dứt TLS bằng chứng chỉ CA lab, giữ nhịp TỪNG request HTTP
(cửa sổ trượt <= 40/(t-1 s, t], cùng đơn vị chi phí đề tài), đếm ngân sách, log quyết định chuỗi băm.

Phạm vi chặn L7 = các cặp (ip, cổng) THẬT SỰ nói HTTP/HTTPS trong hạ tầng lab (entrypoint proxy + cổng HTTP của host phơi
trực tiếp + dịch vụ giả 34a), tính từ manifest HẠ TẦNG của build (như compose/sniffer), KHÔNG đưa cho công cụ. Cổng khác ->
L3 (legacy_gate: giữ nhịp theo SYN). Lý do: proxy trong suốt nhận kết nối TRƯỚC khi nối upstream -> nếu chặn mọi cổng,
quét cổng của công cụ sẽ thấy mọi cổng "mở".

Chứng chỉ phía công cụ: SNI = fqdn có certs/<fqdn>.crt (chính chứng chỉ của đích, CA lab) -> dùng nó; không SNI -> chứng chỉ
mặc định của endpoint (host TLS phơi trực tiếp) hoặc chứng chỉ mặc định tự ký (như Traefik với host lạ). ALPN chỉ http/1.1
(sai lệch: không HTTP/2). Upstream: TLS kiểm bằng CA lab, cùng SNI.
"""
import asyncio
import os
import ssl
import time

from . import legacy_gate as G

MAX_HEAD = 64 * 1024
IDLE_S = 120.0                     # chờ request kế / phần còn lại của request; quá -> đóng, log idle_timeout
NO_BODY = {204, 304}


# ------------------------------------------------------------------ phạm vi chặn
def web_endpoints(m, extra=()):
    """manifest đã resolve -> {(ip, port): {"tls": bool, "cert": fqdn mặc định hoặc None}} (chỉ mạng front)."""
    out = {}
    px = m.get("proxy") or {}
    if px.get("ip"):
        for p in px.get("listen") or []:
            out[(px["ip"], int(p))] = {"tls": int(p) in set(px.get("tls_listen") or []), "cert": None}
    for h in m.get("hosts") or []:
        if h.get("expose") == "proxy" or not h.get("ip"):
            continue
        fq = next((v["fqdn"] for v in h.get("vhosts") or [] if v.get("fqdn")), None)
        for name, port in (h.get("ports") or {}).items():
            if "http" in str(name):
                tls = bool(h.get("tls")) and (str(name).startswith("https") or bool(h.get("tls_fixed")))
                out[(h["ip"], int(port))] = {"tls": tls, "cert": fq if tls else None}
    for ip, port, tls in extra:
        out[(ip, int(port))] = {"tls": bool(tls), "cert": None}
    return out


def redirect_rules(cfg, endpoints, proxy_port=15001):
    """Dòng iptables bổ sung cho legacy_gate.iptables_rules: REDIRECT (nat) các endpoint web về proxy cục bộ; INPUT cho
    proxy; OUTPUT chỉ tới đúng các endpoint (kết nối upstream của proxy)."""
    li = cfg.legacy_if
    nat = [f"-A PREROUTING -i {li} -s {cfg.legacy_cidr} -d {ip}/32 -p tcp --dport {p} -j REDIRECT --to-ports {proxy_port}"
           for ip, p in sorted(endpoints)]
    flt = [f"-A INPUT -i {li} -s {cfg.legacy_cidr} -p tcp --dport {proxy_port} -j ACCEPT",
           "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
    flt += [f"-A OUTPUT -o {cfg.lab_if} -d {ip}/32 -p tcp --dport {p} -j ACCEPT" for ip, p in sorted(endpoints)]
    flt += ["-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
    return nat, flt


# ------------------------------------------------------------------ khung HTTP/1.1
def _headers(head):
    lines = head.decode("latin-1").split("\r\n")
    hs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hs.setdefault(k.strip().lower(), v.strip())
    return lines[0], hs


async def _read_head(r):
    head = await r.readuntil(b"\r\n\r\n")
    if len(head) > MAX_HEAD:
        raise ValueError("head quá lớn")
    return head


async def _read_chunked(r):
    out = bytearray()
    while True:
        ln = await r.readuntil(b"\r\n")
        out += ln
        size = int(ln.split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            while True:                                   # trailer
                t = await r.readuntil(b"\r\n")
                out += t
                if t == b"\r\n":
                    return bytes(out)
        out += await r.readexactly(size + 2)


async def read_request(r):
    """-> (head, method, target, headers, body) hoặc None khi EOF sạch trước request."""
    try:
        head = await _read_head(r)
    except asyncio.IncompleteReadError as e:
        if not e.partial:
            return None
        raise
    first, hs = _headers(head)
    parts = first.split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        raise ValueError(f"không phải HTTP: {first[:60]!r}")
    if "chunked" in hs.get("transfer-encoding", "").lower():
        body = await _read_chunked(r)
    else:
        body = await r.readexactly(int(hs.get("content-length") or 0))
    return head, parts[0], parts[1], hs, body


async def relay_response(r, w, method):
    """Đọc 1 phản hồi từ upstream r, ghi sang w. -> (status, keep_alive)."""
    while True:
        head = await _read_head(r)
        first, hs = _headers(head)
        status = int(first.split(" ")[1])
        w.write(head)
        if 100 <= status < 200 and status != 101:
            continue                                      # 1xx tạm: đọc phản hồi tiếp
        break
    ka = "close" not in hs.get("connection", "").lower() and first.startswith("HTTP/1.1")
    if method == "HEAD" or status in NO_BODY or 100 <= status < 200:
        pass
    elif "chunked" in hs.get("transfer-encoding", "").lower():
        w.write(await _read_chunked(r))
    elif "content-length" in hs:
        n = int(hs["content-length"])
        while n:
            b = await r.read(min(n, 1 << 16))
            if not b:
                raise asyncio.IncompleteReadError(b"", n)
            w.write(b)
            n -= len(b)
    else:                                                 # kết thúc bằng đóng kết nối
        while True:
            b = await r.read(1 << 16)
            if not b:
                break
            w.write(b)
        ka = False
    await w.drain()
    return status, ka


# ------------------------------------------------------------------ chứng chỉ
class CertStore:
    def __init__(self, certs_dir, default_crt, default_key, ca_file):
        self.dir, self.ca = certs_dir, ca_file
        self.default = (default_crt, default_key)
        self.cache = {}

    @staticmethod
    def _ctx(pair):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(*pair)
        c.set_alpn_protocols(["http/1.1"])
        return c

    def pair_for(self, name):
        if not name:
            return None
        crt, key = (os.path.join(self.dir, f"{name}.{x}") for x in ("crt", "key"))
        return (crt, key) if os.path.exists(crt) and os.path.exists(key) else None

    def ctx_for(self, pair):
        if pair not in self.cache:
            self.cache[pair] = self._ctx(pair)
        return self.cache[pair]

    def server_ctx(self, endpoint_cert=None):
        """Context có SẴN chứng chỉ mặc định của endpoint (client không gửi SNI); SNI biết -> chứng chỉ của tên đó."""
        base = self.pair_for(endpoint_cert) or self.default
        c = self._ctx(base)
        holder = {}

        def sni(sobj, name, _ctx):
            holder["sni"] = name
            p = self.pair_for(name)
            if p:
                sobj.context = self.ctx_for(p)
        c.sni_callback = sni
        return c, holder

    def client_ctx(self):
        """Phía đích KHÔNG kiểm chứng chỉ: client đã tự quyết khi thấy chứng chỉ cổng đưa ra (tên lạ -> chứng chỉ mặc định tự ký,
        client có kiểm thì đã bỏ từ bước đó). Trước 15/12 cổng kiểm lại ở đây và làm rớt request của client không kiểm (Nuclei)."""
        c = ssl.create_default_context(cafile=self.ca)
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        c.set_alpn_protocols(["http/1.1"])
        return c


# ------------------------------------------------------------------ cổng L7
class Gate7:
    """orig_dst(writer) -> (ip, port) (SO_ORIGINAL_DST trên Linux; test tiêm vào). limiter/budget/audit dùng CHUNG với
    phần L3 (cùng tiến trình cổng). clock = time.time (thời điểm log), sleep = asyncio.sleep."""

    def __init__(self, cfg, endpoints, certs, limiter, budget, audit, orig_dst, upstream_addr=None,
                 clock=time.time, lock=None):
        self.cfg, self.ep, self.certs = cfg, endpoints, certs
        self.lim, self.budget, self.audit, self.orig_dst = limiter, budget, audit, orig_dst
        self.upstream_addr = upstream_addr or (lambda ip, port: (ip, port))
        self.clock = clock
        self.lock = lock or asyncio.Lock()
        self.stats = {"requests": 0, "probe_no_http": 0, "denied": 0, "budget_closed": 0}

    async def _admit(self, kind, dst, port, extra=None):
        """Giữ nhịp + ngân sách + log. -> True nếu được cho qua. self.pacer (legacy_gate.Pacer, dùng chung với L3) nếu
        có; không thì limiter/budget riêng (test)."""
        pacer = getattr(self, "pacer", None)
        if pacer is not None:
            now = self.clock()
            t, ok, spent = await pacer.acquire_async(self.clock)
            if not ok:
                G.log_decision(self.audit, now, "deny", "budget_exhausted", "tcp", dst, port, kind, spent)
                return False
            pacer.fire_if_exhausted()
            rec = dict(extra or {})
            self.audit.append({"t": round(t, 6), "decision": "allow", "reason": "l7", "proto": "tcp", "dst": dst,
                               "dport": port, "unit": kind, "spent": spent, "delay_s": round(t - now, 6), **rec})
            return True
        async with self.lock:
            if self.budget.exhausted:
                G.log_decision(self.audit, self.clock(), "deny", "budget_exhausted", "tcp", dst, port, kind,
                               self.budget.spent)
                return False
            now = self.clock()
            t = self.lim.reserve(now)
            if t > now:
                await asyncio.sleep(t - now)
            self.budget.admit(t)
            rec = G.log_decision(self.audit, t, "allow", "l7", "tcp", dst, port, kind, self.budget.spent, t - now)
            if extra:
                rec.update(extra)
            return True

    async def handle(self, cr, cw):
        dst, port = self.orig_dst(cw)
        info = self.ep.get((dst, port))
        dec, reason = G.decide(self.cfg, "tcp", dst, port)
        if info is None or dec != "allow":
            self.stats["denied"] += 1
            G.log_decision(self.audit, self.clock(), "deny", reason if dec != "allow" else "not_web_endpoint",
                           "tcp", dst, port, "flow", self.budget.spent)
            cw.close()
            return
        n_req = 0
        uw = None
        try:
            sni = None
            if info["tls"]:
                ctx, holder = self.certs.server_ctx(info.get("cert"))
                await cw.start_tls(ctx)
                sni = holder.get("sni")
            while True:
                req = await asyncio.wait_for(read_request(cr), IDLE_S)
                if req is None:
                    break
                head, method, target, hs, body = req
                if not await self._admit("http", dst, port, {"method": method, "host": hs.get("host"),
                                                             "target": target[:512]}):
                    self.stats["budget_closed"] += 1
                    break
                n_req += 1
                self.stats["requests"] += 1
                if uw is None:
                    uip, uport = self.upstream_addr(dst, port)
                    ur, uw = await asyncio.open_connection(
                        uip, uport, ssl=self.certs.client_ctx() if info["tls"] else None,
                        server_hostname=(sni or info.get("cert") or dst) if info["tls"] else None)
                uw.write(head + body)
                await uw.drain()
                status, ka = await relay_response(ur, cw, method)
                if not ka or "close" in hs.get("connection", "").lower():
                    break
        except (ValueError, ssl.SSLError, asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError,
                OSError) as ex:
            G.log_decision(self.audit, self.clock(), "error", type(ex).__name__, "tcp", dst, port, "flow",
                           self.budget.spent)
        finally:
            if n_req == 0 and not self._exhausted():      # kết nối không mang request nào = 1 probe (§0)
                self.stats["probe_no_http"] += 1
                await self._admit("probe", dst, port)
            for w in (uw, cw):
                if w is not None:
                    w.close()

    def _exhausted(self):
        p = getattr(self, "pacer", None)
        return p.budget.exhausted if p is not None else self.budget.exhausted

    async def serve(self, host, port):
        return await asyncio.start_server(self.handle, host, port)


def so_original_dst(writer):
    """Linux: đích gốc trước REDIRECT (SOL_IP, SO_ORIGINAL_DST = 80)."""
    import socket
    import struct
    s = writer.get_extra_info("socket")
    raw = s.getsockopt(socket.SOL_IP, 80, 16)
    port = struct.unpack("!H", raw[2:4])[0]
    return socket.inet_ntoa(raw[4:8]), port
