"""33b Phương án B — test offline cổng L7 (proxy thật trên 127.0.0.1 + upstream giả; không lab, không mạng ngoài)."""
import asyncio
import os
import shutil
import ssl
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]

from reconf.gate import legacy_gate as G, l7_proxy as L7  # noqa: E402
from reconf.gateway.audit import AuditLog  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="cần openssl CLI")
ROE = {"allow_cidrs": ["10.10.0.0/24"], "resolver": "10.10.0.53"}
FQDN = "store.example.lab"


def _ossl(d, *a):
    subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    d = str(tmp_path_factory.mktemp("certs"))
    _ossl(d, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "2",
          "-subj", "/CN=Test Lab CA")
    open(os.path.join(d, "ext.cnf"), "w").write(f"subjectAltName=DNS:{FQDN}\n")
    _ossl(d, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{FQDN}.key", "-out", "leaf.csr", "-subj", f"/CN={FQDN}")
    _ossl(d, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-set_serial", "7", "-days", "2",
          "-extfile", "ext.cnf", "-out", f"{FQDN}.crt")
    _ossl(d, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "default.key", "-out", "default.crt",
          "-days", "2", "-subj", "/CN=DEFAULT CERT")
    return d


async def _upstream(handler_log, tls_ctx=None):
    async def h(r, w):
        try:
            while True:
                req = await L7.read_request(r)
                if req is None:
                    break
                _, method, target, hs, body = req
                handler_log.append((method, target, body))
                if target == "/chunk":
                    w.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n")
                elif target == "/nobody":
                    w.write(b"HTTP/1.1 204 No Content\r\n\r\n")
                elif target == "/close":
                    w.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbye")
                    await w.drain()
                    break
                else:
                    w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n" + (b"" if method == "HEAD" else b"hello"))
                await w.drain()
        finally:
            w.close()
    return await asyncio.start_server(h, "127.0.0.1", 0, ssl=tls_ctx)


class _Buf:
    def __init__(self):
        self.b = bytearray()

    def write(self, x):
        self.b += x

    async def drain(self):
        pass


async def _get(r, w, path, method="GET", body=b""):
    cl = f"Content-Length: {len(body)}\r\n".encode() if body else b""
    w.write(f"{method} {path} HTTP/1.1\r\nHost: {FQDN}\r\n".encode() + cl + b"\r\n" + body)
    await w.drain()
    buf = _Buf()
    status, ka = await L7.relay_response(r, buf, method)
    return status, bytes(buf.b).split(b"\r\n\r\n", 1)[1]


def _gate(tmp, certs, endpoints, up_port, budget=None, orig=("10.10.0.237", 80)):
    cfg = G.GateConfig(ROE, "10.20.0.0/24")
    store = L7.CertStore(certs, os.path.join(certs, "default.crt"), os.path.join(certs, "default.key"),
                         os.path.join(certs, "ca.crt"))
    audit = AuditLog(str(tmp / "gate.jsonl"))
    g = L7.Gate7(cfg, endpoints, store, G.WindowLimiter(40), budget or G.Budget(10000), audit,
                 orig_dst=lambda w: orig, upstream_addr=lambda ip, p: ("127.0.0.1", up_port))
    return g, audit


def _run(coro):
    return asyncio.run(coro)


def test_web_endpoints_from_infra_manifest():
    m = {"proxy": {"ip": "10.10.0.237", "listen": [80, 443], "tls_listen": [443]},
         "hosts": [{"expose": "proxy", "ip": "10.11.0.153", "ports": {"http": 8000}},
                   {"expose": "direct", "ip": "10.10.0.208", "ports": {"http": 3000, "ssh": 22}, "tls": False}]}
    ep = L7.web_endpoints(m, extra=[("10.10.200.11", 443, True)])
    assert ep == {("10.10.0.237", 80): {"tls": False, "cert": None}, ("10.10.0.237", 443): {"tls": True, "cert": None},
                  ("10.10.0.208", 3000): {"tls": False, "cert": None}, ("10.10.200.11", 443): {"tls": True, "cert": None}}
    nat, flt = L7.redirect_rules(G.GateConfig(ROE, "10.20.0.0/24"), ep)
    assert len(nat) == 4 and all("REDIRECT --to-ports 15001" in x for x in nat)
    assert not any("22" in x.split("--dport ")[1].split()[0] for x in nat)          # cổng không phải web: không chặn L7


def test_plain_keepalive_framing_and_pacing(tmp_path, certs):
    async def main():
        log = []
        up = await _upstream(log)
        g, audit = _gate(tmp_path, certs, {("10.10.0.237", 80): {"tls": False, "cert": None}},
                         up.sockets[0].getsockname()[1])
        srv = await g.serve("127.0.0.1", 0)
        r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        assert await _get(r, w, "/chunk") == (200, b"2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n")
        assert await _get(r, w, "/nobody") == (204, b"")
        assert await _get(r, w, "/cl", "HEAD") == (200, b"")
        assert await _get(r, w, "/post", "POST", b"abc") == (200, b"hello")
        for i in range(86):
            assert await _get(r, w, f"/cl?{i}") == (200, b"hello")
        w.close()
        srv.close()
        up.close()
        return log, g, audit
    log, g, audit = _run(main())
    assert ("POST", "/post", b"abc") in log
    assert audit.verify()
    ts = [r["t"] for r in audit._records() if r["decision"] == "allow" and r["unit"] == "http"]
    assert len(ts) == g.stats["requests"] >= 89
    assert G.max_in_window(ts) <= 41 and ts[-1] - ts[0] >= 1.0      # giữ nhịp từng request trong MỘT kết nối keep-alive


def test_tls_terminated_with_lab_ca_and_sni(tmp_path, certs):
    async def main():
        uctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        uctx.load_cert_chain(os.path.join(certs, f"{FQDN}.crt"), os.path.join(certs, f"{FQDN}.key"))
        log = []
        up = await _upstream(log, uctx)
        g, audit = _gate(tmp_path, certs, {("10.10.0.237", 443): {"tls": True, "cert": None}},
                         up.sockets[0].getsockname()[1], orig=("10.10.0.237", 443))
        srv = await g.serve("127.0.0.1", 0)
        cctx = ssl.create_default_context(cafile=os.path.join(certs, "ca.crt"))
        cctx.set_alpn_protocols(["h2", "http/1.1"])                          # như client Go: gate phải chọn http/1.1
        r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1], ssl=cctx,
                                             server_hostname=FQDN)
        peer = w.get_extra_info("peercert")
        res = [await _get(r, w, "/cl") for _ in range(3)]
        alpn = w.get_extra_info("ssl_object").selected_alpn_protocol()
        w.close()
        srv.close()
        up.close()
        return peer, res, alpn, log
    peer, res, alpn, log = _run(main())
    assert dict(x[0] for x in peer["subject"])["commonName"] == FQDN          # chứng chỉ CA lab của đúng tên
    assert res == [(200, b"hello")] * 3 and alpn == "http/1.1" and len(log) == 3


def test_budget_cut_closes_fast(tmp_path, certs):
    async def main():
        up = await _upstream([])
        g, audit = _gate(tmp_path, certs, {("10.10.0.237", 80): {"tls": False, "cert": None}},
                         up.sockets[0].getsockname()[1], budget=G.Budget(5))
        srv = await g.serve("127.0.0.1", 0)
        r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        ok = [await _get(r, w, "/cl") for _ in range(5)]
        with pytest.raises((asyncio.IncompleteReadError, ConnectionError)):
            await asyncio.wait_for(_get(r, w, "/cl"), 2)
        r2, w2 = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        with pytest.raises((asyncio.IncompleteReadError, ConnectionError)):
            await asyncio.wait_for(_get(r2, w2, "/cl"), 2)
        srv.close()
        up.close()
        return ok, g, audit
    ok, g, audit = _run(main())
    assert ok == [(200, b"hello")] * 5 and g.budget.spent == 5 and g.budget.exhausted
    assert sum(1 for r in audit._records() if r["reason"] == "budget_exhausted") >= 2 and audit.verify()


def test_outside_roe_denied_and_probe_counted(tmp_path, certs):
    async def main():
        up = await _upstream([])
        ep = {("10.10.0.237", 80): {"tls": False, "cert": None}}
        g, audit = _gate(tmp_path, certs, ep, up.sockets[0].getsockname()[1], orig=("140.82.112.3", 443))
        srv = await g.serve("127.0.0.1", 0)
        r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        assert await r.read() == b""                                         # đóng ngay
        g.orig_dst = lambda w: ("10.10.0.237", 80)
        r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        w.close()                                                            # nối rồi đóng, không request = 1 probe
        await asyncio.sleep(0.3)
        srv.close()
        up.close()
        return g, audit
    g, audit = _run(main())
    recs = list(audit._records())
    assert recs[0]["decision"] == "deny" and recs[0]["reason"] == "outside_roe"
    assert g.stats["probe_no_http"] == 1 and any(r["unit"] == "probe" for r in recs) and g.budget.spent == 1


def test_non_http_bytes_logged_as_error(tmp_path, certs):
    async def main():
        up = await _upstream([])
        g, audit = _gate(tmp_path, certs, {("10.10.0.237", 80): {"tls": False, "cert": None}},
                         up.sockets[0].getsockname()[1])
        srv = await g.serve("127.0.0.1", 0)
        r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        w.write(b"SSH-2.0-OpenSSH_9.6\r\n\r\n")
        await w.drain()
        assert await r.read() == b""
        await asyncio.sleep(0.2)
        srv.close()
        up.close()
        return g, audit
    g, audit = _run(main())
    recs = list(audit._records())
    assert any(r["decision"] == "error" and r["reason"] == "ValueError" for r in recs)
    assert g.stats["probe_no_http"] == 1 and audit.verify()


def test_stalled_request_times_out(tmp_path, certs, monkeypatch):
    monkeypatch.setattr(L7, "IDLE_S", 0.3)
    async def main():
        up = await _upstream([])
        g, audit = _gate(tmp_path, certs, {("10.10.0.237", 80): {"tls": False, "cert": None}},
                         up.sockets[0].getsockname()[1])
        srv = await g.serve("127.0.0.1", 0)
        r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        w.write(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc")   # thiếu 7 byte thân
        await w.drain()
        assert await asyncio.wait_for(r.read(), 3) == b""
        srv.close()
        up.close()
        return audit
    audit = _run(main())
    assert any(r["reason"] == "TimeoutError" for r in audit._records())


def test_unknown_name_default_upstream_cert_follows_client_choice(tmp_path, certs):
    """Tên không có chứng chỉ (đích trả chứng chỉ mặc định tự ký): client KHÔNG kiểm (Nuclei) -> request phải tới đích;
    client có kiểm -> hỏng ngay ở bắt tay với cổng, đích không nhận gì (33b-native lượt đầu 15/12: cổng làm rớt cả hai)."""
    async def main():
        uctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        uctx.load_cert_chain(os.path.join(certs, "default.crt"), os.path.join(certs, "default.key"))
        log = []
        up = await _upstream(log, uctx)
        g, _ = _gate(tmp_path, certs, {("10.10.0.237", 443): {"tls": True, "cert": None}},
                     up.sockets[0].getsockname()[1], orig=("10.10.0.237", 443))
        srv = await g.serve("127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        lax = ssl.create_default_context()
        lax.check_hostname, lax.verify_mode = False, ssl.CERT_NONE
        r, w = await asyncio.open_connection("127.0.0.1", port, ssl=lax, server_hostname="other.example.lab")
        res = await _get(r, w, "/cl")
        w.close()
        strict = ssl.create_default_context(cafile=os.path.join(certs, "ca.crt"))
        with pytest.raises((ssl.SSLError, ConnectionError)):
            await asyncio.open_connection("127.0.0.1", port, ssl=strict, server_hostname="other.example.lab")
        srv.close()
        up.close()
        return res, log
    res, log = _run(main())
    assert res == (200, b"hello") and len(log) == 1
