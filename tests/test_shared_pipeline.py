"""Doi xung toan chuoi GT <-> bo cham (P7).

(A) Chung minh DUNG CHUNG (cung doi tuong ham, khong phai ban sao): bo phan loai Q1 (classify / fingerprint /
    is_relaxed / is_listing / header_versions), bo chuan hoa (canon_url, normalize_route, pattern_regex), worker HTTP
    (labhttp.fetch) cua oracle va attacker.
(B) Differential >= 20 ca bien: MOT phan hoi tho (byte tu may chu cuc bo) -> labhttp.fetch MOT lan -> dua cung dict
    vao duong ong GT (adjudicate.classify + build.endpoint_url) va duong ong cham (library.record_http -> fact ->
    score.match). Yeu cau: nhan giong het; fact attacker khop dung muc GT sinh tu cung phan hoi (va chi muc do);
    nhan != exists -> ca hai phia deu khong co endpoint.
"""
import os
import re
import socket
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

import labhttp  # noqa: E402
import gt_oracle  # noqa: E402
from reconf import classify as Q1  # noqa: E402
from reconf.schema import canonical as CN  # noqa: E402
from reconf.lib import library as L, score as SC  # noqa: E402
from v2.gt import adjudicate as A, build as B, routes as R  # noqa: E402


# ------------------------------------------------------------------ (A) cung doi tuong
def test_oracle_and_scorer_share_classifier_objects():
    assert A.classify is Q1.classify is L.classify
    assert A.fingerprint is Q1.fingerprint is L.fingerprint
    assert A.is_listing is Q1.is_listing is L.is_listing
    assert A.header_versions is Q1.header_versions is L.header_versions
    assert B.is_relaxed is Q1.is_relaxed


def test_oracle_and_scorer_share_canonicalizers():
    assert B.canon_url is CN.canon_url is L.canon_url
    assert B.canon_service is CN.canon_service is L.canon_service
    assert SC.normalize_route is R.normalize_route and SC.pattern_regex is R.pattern_regex


def test_both_lab_workers_use_the_same_fetch():
    for w in ("gt_oracle_worker.py", "attack_worker.py"):
        src = open(os.path.join(ROOT, "scripts", w), encoding="utf-8").read()
        assert re.search(r"^from labhttp import .*\bfetch\b", src, re.M), w


def test_worker_listing_copy_equals_shared_classifier():
    """attack_worker chay trong container chi co stdlib -> giu BAN SAO is_listing/listing_entries; phai trung khop."""
    import attack_worker as W
    assert W.LISTING_MARKERS == Q1.LISTING_MARKERS
    bodies = ["<title>Index of /files</title><a href=\"a.txt\">a</a><a href=\"sub/\">s</a><a href=\"../\">up</a>",
              "<html><title>listing directory /x</title><a href=\"/x/y.js\">y</a></html>",
              '<ul id="files"><li><a href="/d/k">k</a></li></ul>', "<html>Home</html>", ""]
    for b in bodies:
        for st in (200, 403):
            r = {"status": st, "body_head": b}
            assert W.is_listing(r) == Q1.is_listing(r)
        for d in ("/files/", "/files", "/x", "/d/"):
            assert W.listing_entries(b, d) == Q1.listing_entries(b, d)


# ------------------------------------------------------------------ may chu phan hoi tho
def _raw(status, reason, headers=(), body=b""):
    h = "".join(f"{k}: {v}\r\n" for k, v in headers)
    return (f"HTTP/1.1 {status} {reason}\r\n{h}Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode() + body


CRS = (b"<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>"
       b"\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
SOFT = b"<html><body>Oops, page not here (custom)</body></html>"
LIST = b"<html><title>Index of /files</title><a href=\"a.txt\">a</a><a href=\"sub/\">sub</a></html>"

RAW = {}


class _Srv:
    def __init__(self):
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(16)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            data = b""
            while b"\r\n\r\n" not in data:
                d = c.recv(4096)
                if not d:
                    break
                data += d
            line = data.split(b"\r\n", 1)[0].decode()
            path = line.split(" ")[1] if " " in line else "/"
            c.sendall(RAW.get(path, _raw(404, "Not Found", body=b"nf")))
            c.close()


@pytest.fixture(scope="module")
def srv():
    s = _Srv()
    yield s
    s.s.close()


# (ten, origin, duong dan hoi, route GT (None = normalize_route(path)), phan hoi tho, nhan mong doi)
H80, H8080, HS = "http://app.example.lab:80", "http://app.example.lab:8080", "https://app.example.lab:443"
CASES = [
    ("200 thuong", H80, "/admin", None, _raw(200, "OK", body=b"admin"), "exists"),
    ("'/' cuoi", H80, "/admin/", None, _raw(200, "OK", body=b"a"), "exists"),
    ("hoa/thuong path giu nguyen", H80, "/Admin/Panel", None, _raw(200, "OK", body=b"a"), "exists"),
    ("cong khac mac dinh", H8080, "/console", None, _raw(200, "OK", body=b"c"), "exists"),
    ("https 443 mac dinh", HS, "/login", None, _raw(200, "OK", body=b"l"), "exists"),
    ("percent-encoding", H80, "/files/a%20b.txt", None, _raw(200, "OK", body=b"x"), "exists"),
    ("route tham so so", H80, "/api/items/42", "/api/items/{id}", _raw(200, "OK", body=b"{}"), "exists"),
    ("route tham so uuid", H80, "/api/u/123e4567-e89b-12d3-a456-426614174000", "/api/u/{id}",
     _raw(200, "OK", body=b"{}"), "exists"),
    ("query dinh danh route", H80, "/?p=10", None, _raw(200, "OK", body=b"post"), "exists"),
    ("query khong dinh danh", H80, "/search?utm=1", None, _raw(200, "OK", body=b"s"), "exists"),
    ("rest_route", H80, "/?rest_route=/wp/v2/users", None, _raw(200, "OK", body=b"[]"), "exists"),
    ("401 auth", H80, "/private", None, _raw(401, "Unauthorized", [("WWW-Authenticate", "Basic")]), "exists"),
    ("403 cua app", H80, "/secret", None, _raw(403, "Forbidden", body=b"app says no"), "exists"),
    ("405", H80, "/api/post-only", None, _raw(405, "Method Not Allowed"), "exists"),
    ("301 cung origin (them '/')", H80, "/docs", None, _raw(301, "Moved", [("Location", "/docs/")]), "exists"),
    ("302 tuyet doi cung origin", H8080, "/go", None,
     _raw(302, "Found", [("Location", "http://app.example.lab:8080/home")]), "exists"),
    ("302 sang origin khac", H80, "/out", None, _raw(302, "Found", [("Location", "https://app.example.lab/")]),
     "redirect"),
    ("302 mat cong (origin khac)", H8080, "/lost", None,
     _raw(302, "Found", [("Location", "http://app.example.lab/home")]), "redirect"),
    ("404", H80, "/nope", None, _raw(404, "Not Found", body=b"nf"), "absent"),
    ("soft-404 200", H80, "/maybe", None, _raw(200, "OK", body=SOFT), "soft404"),
    ("trang chan CRS", H80, "/etc/passwd", None,
     _raw(403, "Forbidden", [("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")], CRS), "blocked"),
    ("429", H80, "/rl", None, _raw(429, "Too Many Requests"), "blocked"),
    ("500", H80, "/boom", None, _raw(500, "Internal Server Error", body=b"e"), "relaxed_exists"),
    ("502", H80, "/gw", None, _raw(502, "Bad Gateway", body=b"g"), "error"),
    ("liet ke thu muc", H80, "/files/", None, _raw(200, "OK", [("Content-Type", "text/html")], LIST), "exists"),
    ("header phien ban", H80, "/v", None, _raw(200, "OK", [("Server", "Apache/2.4.58"), ("X-Powered-By", "PHP/8.2.1")],
                                               b"v"), "exists"),
    ("than rong 200", H80, "/empty", None, _raw(200, "OK"), "exists"),
]


def _fp(srv):
    """Van tay soft-404 cua origin, lay qua CUNG fetch (nhu pha 1 cua oracle)."""
    samples = []
    for suffix in ("", ".html"):
        tok = "nx-tok123" + suffix
        RAW["/" + tok] = _raw(200, "OK", body=SOFT)
        r = labhttp.fetch("http", "127.0.0.1", srv.port, "/" + tok, "app.example.lab")
        samples.append((gt_oracle._url(H80, "/" + tok), "nx-tok123", r))
    return Q1.fingerprint(samples)


def _pipelines(origin, path, route, resp, fp):
    lab_g = A.classify(resp, gt_oracle._url(origin, path), fp)          # duong ong GT (oracle)
    gt_facts = []
    if lab_g.label == "exists":
        gt_facts.append({"type": "endpoint", "value": B.endpoint_url(origin, route),
                         "attributes": {"origin": origin, "route": route}})
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/16"])          # duong ong cham (attacker -> fact)
    lab_a = L.record_http(st, "cd_generic", origin, path, resp, fp=fp)
    hits, _ = SC.match({"facts": gt_facts}, st.facts)
    return lab_g, lab_a, gt_facts, st, hits


@pytest.mark.parametrize("name,origin,path,route,raw,want", CASES, ids=[c[0] for c in CASES])
def test_same_raw_response_same_result_in_gt_and_scorer(srv, name, origin, path, route, raw, want):
    fp = _fp(srv)
    RAW[path] = raw
    resp = labhttp.fetch("http", "127.0.0.1", srv.port, path, "app.example.lab")   # MOT lan, dung cho ca hai
    route = route or R.normalize_route(path)
    lab_g, lab_a, gt_facts, st, hits = _pipelines(origin, path, route, resp, fp)
    assert lab_g == lab_a and lab_g.label == want, (lab_g, lab_a)
    eps = [v for (t, v) in st.facts if t == "endpoint"]
    if want == "exists":
        assert len(eps) == 1 and len(gt_facts) == 1
        assert hits["endpoint"][gt_facts[0]["value"]] == eps                 # khop dung muc do
        if "{" not in route and "?" not in path:
            assert eps[0] == gt_facts[0]["value"]                          # cung gia tri chinh tac
        # co query: gia tri attacker giu query (canon_url), route GT bo khoa khong dinh danh -> khop qua route
    else:
        assert eps == [] and gt_facts == []


def test_case_count_at_least_20():
    assert len(CASES) >= 20


def test_dedup_trailing_slash_and_default_port_collapse_identically():
    a = CN.canon_url("http://APP.example.lab:80/admin/")
    b = B.endpoint_url("http://app.example.lab:80", "/admin")
    assert a == b == "http://app.example.lab/admin"
    assert CN.canon_url("https://app.example.lab:443/") == B.endpoint_url("https://app.example.lab:443", "/")
    assert CN.canon_url("http://app.example.lab:8080/x") == "http://app.example.lab:8080/x"


def test_relaxed_tier_reachable_by_scorer(srv):
    """Truoc day xfail (bat doi xung: 0/58 muc relaxed tim duoc). Nay: cung nhan relaxed_exists o oracle va attacker;
    che do relaxed tinh, che do strict trung tinh; trang thai policy (facts/seen) khong doi."""
    RAW["/needs-param"] = _raw(500, "Internal Server Error", body=b"missing id")
    resp = labhttp.fetch("http", "127.0.0.1", srv.port, "/needs-param", "app.example.lab")
    lab = A.classify(resp, gt_oracle._url(H80, "/needs-param"), [])
    assert B.is_relaxed(lab)                                               # oracle: vao tang relaxed
    rel = {"facts": [{"type": "endpoint", "value": B.endpoint_url(H80, "/needs-param"),
                      "attributes": {"origin": H80, "route": "/needs-param"}}]}
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/16"])
    L.record_http(st, "cd_generic", H80, "/needs-param", resp, fp=[])
    assert st.facts == {} and st.seen[(H80, "/needs-param")] == "error"          # policy thay nhu cu
    assert list(st.relaxed_facts) == [("endpoint", B.endpoint_url(H80, "/needs-param"))]
    r = SC.recall(rel, st.facts, relaxed_facts=st.relaxed_facts, mode="relaxed")[0]
    assert r["per_type"]["endpoint"]["found"] == 1 and r["per_type"]["endpoint"]["fp"] == 0
    s = SC.recall({"facts": []}, st.facts, relaxed_facts=st.relaxed_facts, mode="strict")[0]
    assert s["per_type"]["endpoint"]["fp"] == 0 and s["per_type"]["endpoint"]["n_facts"] == 0
