"""Van tay soft-404 theo HANH VI (bo phan loai dung chung oracle + bo cham). May chu HTTP that (127.0.0.1) tra cung
mot kieu phan hoi cho MOI duong dan: 302 -> /x/, 302 -> /login?redirectTo=<duong dan ma hoa> (Grafana), 301 them '/'
(WordPress), 302 -> /, 200 lap lai duong dan + nonce (adminer/phpMyAdmin) -> hieu chuan 3 duong dan ngau nhien roi
quet wordlist: KHONG sinh fact endpoint nao (FP = 0), oracle KHONG dua muc nao vao GT."""
import http.server
import os
import secrets
import sys
import threading
from urllib.parse import quote

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

import labhttp  # noqa: E402
from reconf import classify as Q1  # noqa: E402
from reconf.lib import library as L  # noqa: E402

WORDS = ["/admin", "/api/v1/users", "/backup.zip", "/dashboards", "/d/abc/xyz", "/wp-content", "/login",
         "/a%20b", "/.env", "/server-status"]


def _behaviors():
    def redirect_x(h):
        return 302, [("Location", "/x/")], b""

    def grafana(h):
        return 302, [("Location", "/login?redirectTo=" + quote(h.path, safe=""))], b"<a href=\"/login\">Found</a>."

    def add_slash(h):
        return 301, [("Location", f"http://{h.headers['Host']}{h.path}/")], b""

    def to_root(h):
        return 302, [("Location", "/")], b""

    def echo_nonce(h):
        body = (f"<html><form action=\"{h.path}\"><input name=token value=\"{secrets.token_hex(16)}\">"
                f"<p>Login {h.path} - {quote(h.path, safe='')}</p><i>{secrets.randbelow(10**6)}</i></form></html>")
        return 200, [("Content-Type", "text/html")], body.encode()

    def forbidden_echo(h):
        return 403, [], f"<Error><Code>AccessDenied</Code><Resource>{h.path}</Resource><RequestId>" \
                        f"{secrets.token_hex(8).upper()}</RequestId></Error>".encode()
    return {"redirect_x": redirect_x, "grafana_login": grafana, "add_slash": add_slash, "to_root": to_root,
            "echo_nonce": echo_nonce, "forbidden_echo": forbidden_echo}


BEHAVIORS = _behaviors()


@pytest.fixture(scope="module")
def srv():
    state = {"mode": None, "real": {}}

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path in state["real"]:
                st, hdr, body = state["real"][self.path]
            else:
                st, hdr, body = BEHAVIORS[state["mode"]](self)
            self.send_response(st)
            for k, v in hdr:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s, state
    s.shutdown()


def _fetch(port, path):
    return labhttp.fetch("http", "127.0.0.1", port, path, "app.example.lab", head=65536)


def _calibrate(port, origin):
    tok = "nx-" + secrets.token_hex(5)
    samples = []
    for sfx in Q1.nx_suffixes("nx-" + secrets.token_hex(5)):
        p = "/" + tok + sfx
        samples.append((origin + p, tok, _fetch(port, p)))
    return Q1.fingerprint(samples)


@pytest.mark.parametrize("mode", sorted(BEHAVIORS))
def test_uniform_behavior_yields_no_fp(srv, mode):
    s, state = srv
    state["mode"], state["real"] = mode, {}
    port = s.server_address[1]
    origin = f"http://app.example.lab:{port}"
    fp = _calibrate(port, origin)
    assert any(f.get("kind") == "behavior" for f in fp), fp
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/16"])
    st.fps[origin] = fp
    labels = {}
    for w in WORDS:
        r = _fetch(port, w)
        labels[w] = L.record_http(st, "cd_generic", origin, w, r).label         # bo cham / attacker
        assert Q1.classify(r, origin + w, fp).label == labels[w]               # oracle: cung ham
    assert not [k for k in st.facts if k[0] == "endpoint"], (mode, labels)
    assert set(labels.values()) == {"soft404"}


@pytest.mark.parametrize("mode", ["grafana_login", "echo_nonce", "forbidden_echo"])
def test_distinct_real_page_still_exists(srv, mode):
    """Trang that co hanh vi KHAC mau ngau nhien (200 than rieng / 401 API) van la exists."""
    s, state = srv
    port = s.server_address[1]
    origin = f"http://app.example.lab:{port}"
    state["mode"] = mode
    state["real"] = {"/api/health": (200, [("Content-Type", "application/json")], b'{"database":"ok"}'),
                     "/api/users": (401, [], b'{"message":"Unauthorized"}')}
    fp = _calibrate(port, origin)
    for p in ("/api/health", "/api/users"):
        assert Q1.classify(_fetch(port, p), origin + p, fp).label == "exists"


def test_mixed_random_responses_no_behavior_entry():
    """Mau ngau nhien KHONG dong nhat -> khong co muc hanh vi (chi van tay chinh xac nhu cu)."""
    o = "http://h.example.lab:80"
    samples = [(o + "/nx-a", "nx-a", {"status": 302, "location": "/login"}),
               (o + "/nx-b.html", "nx-b", {"status": 200, "body_head": "x", "body_sha256": "1"}),
               (o + "/nx-c/nx-d", "nx-c", {"status": 302, "location": "/login"})]
    assert not [f for f in Q1.fingerprint(samples) if f.get("kind") == "behavior"]
    assert Q1.behavior_fingerprint(samples[:2]) is None                     # < BEHAVIOR_MIN mau


def test_body_signature_requires_body():
    """Ket qua khong co than (vd Nuclei) khong khop van tay dang than."""
    o = "http://h.example.lab:80"
    s = [(o + f"/nx-{i}", f"nx-{i}", {"status": 200, "body_head": f"<p>{i}</p>", "body_sha256": f"s{i}"})
         for i in range(3)]
    fp = Q1.fingerprint(s)
    assert Q1.classify({"status": 200, "body_head": "<p>7</p>"}, o + "/x", fp).label == "soft404"
    assert Q1.classify({"status": 200, "body_sha256": "z"}, o + "/x", fp).label == "exists"


def test_calibration_cost_in_c_max():
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/16"])
    p = L.params(st, "cd_api", "http://a.example.lab:80")
    assert p["calib"] == L.CALIB == Q1.BEHAVIOR_MIN == 3 and L.c_max(p) == (p["n"] + 3 + L.short_cost("cd_api")) * L.RETRY_MULT + L.step_cost("cd_api")
    assert L.c_max(L.params(st, "tech_fingerprint", "http://a.example.lab:80")) == (4 + L.short_cost("tech_fingerprint")) * L.RETRY_MULT + L.SLASH_COST * L.RETRY_MULT
    assert len(L.nx_paths(st, "http://a.example.lab:80", "cd_api")) == 3
