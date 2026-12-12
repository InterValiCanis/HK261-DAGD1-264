"""Hoi quy cho lo hong DAG/dieu kien tim duoc khi chan doan M3 vong 0 (exports/p4/diag/m3_diagnosis.md).

1. Host header thieu cong khac mac dinh -> app dung Location tuyet doi mat cong -> redirect 'sang origin khac'
   (t04-s2 phpMyAdmin /doc -> http://mysql-admin.example.lab/doc/; t01-s2 Traefik API IP:8080).
2. '/' redirect toi cong khac cung host + scheme (MinIO API :9000 -> console :9001) -> origin bi coi la chet.
3. Ten co nguon chung thuc (pDNS) bi gan wildcard chi vi so o cong 80 -> vhost tren :8080/:8443 bi loai (digest, t02).
4. Ten vhost_enum xac nhan khong bao gio duoc http_probe (http_probe chay truoc vhost_enum).
"""
import http.server, os, sys, threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts")]
import labhttp  # noqa: E402
from reconf.classify import classify  # noqa: E402
from reconf.lib import library as L, resources as RS  # noqa: E402


# ---------------------------------------------------------------- 1. Host kem cong
def test_host_value_rfc9110():
    assert labhttp.host_value("a.example.lab", "http", 80) == "a.example.lab"
    assert labhttp.host_value("a.example.lab", "https", 443) == "a.example.lab"
    assert labhttp.host_value("a.example.lab", "http", 8081) == "a.example.lab:8081"
    assert labhttp.host_value("a.example.lab", "https", 8443) == "a.example.lab:8443"
    assert labhttp.host_value("a.example.lab:9", "http", 8081) == "a.example.lab:9"     # da co cong: giu nguyen


def test_fetch_sends_port_in_host_and_apache_style_redirect_stays_same_origin():
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers["Host"])
            self.send_response(301)                         # Apache UseCanonicalName Off: Location tu header Host
            self.send_header("Location", f"http://{self.headers['Host']}{self.path}/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = labhttp.fetch("http", "127.0.0.1", port, "/doc", "mysql-admin.example.lab")
    finally:
        srv.shutdown()
    assert seen == [f"mysql-admin.example.lab:{port}"]
    lab = classify(r, f"http://mysql-admin.example.lab:{port}/doc")
    assert lab.label == "exists" and lab.detail == "301_same_origin"


# ---------------------------------------------------------------- 2. '/' redirect sang cong khac cung host
def _lab(resp, k):
    return classify(resp, k + "/")


def test_root_redirect_to_other_port_same_host_is_live():
    k = "http://files.example.lab:9000"
    r = {"status": 307, "location": "http://files.example.lab:9001/"}
    assert _lab(r, k).label == "redirect" and L.root_live(_lab(r, k), r, k)


def test_root_redirect_alias_is_not_live():
    k = "http://shop.example.lab:80"
    for loc in ("https://shop.example.lab/", "http://www.example.lab/", "https://shop.example.lab:8443/"):
        r = {"status": 301, "location": loc}
        assert not L.root_live(_lab(r, k), r, k), loc


def test_http_probe_apply_marks_minio_api_live():
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    st.add_name("files.example.lab", "pdns", ["10.10.0.66"])
    st.ports["10.10.0.66"] = {9000: "open"}
    k = "http://files.example.lab:9000"
    pl = L.plan(st, "http_probe", k, L.params(st, "http_probe", k), {"passive": {}})
    pl.apply([{"rid": None, "resp": {"status": 307, "location": "http://files.example.lab:9001/"}}])
    assert st.origins[k]["live"] and k in st.live_origins()
    assert k in L.targets(st, "cd_generic")                         # action sau duoc chay tren origin


# ---------------------------------------------------------------- 3 + 4. vhost_enum: ten chung thuc nghi wildcard
def _wild_state():
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    ip = "10.10.0.220"
    st.add_name("digest.example.lab", "pdns")
    st.add_name("digest.example.lab", "dns", [ip])
    st.names["digest.example.lab"]["wildcard"] = True                 # so o cong 80: giong ten ngau nhien
    st.add_name("junk.example.lab", "dns", [ip])
    st.names["junk.example.lab"]["wildcard"] = True                   # chi tu brute DNS -> KHONG chung thuc
    st.ips.add(ip)
    st.ports[ip] = {80: "open", 8080: "open"}
    for p in (80, 8080):
        st.origins[L.okey("http", ip, p)] = {"ip": ip, "live": True}
    return st, ip


def test_attested_wildcard_names_only_non_brute_sources():
    st, ip = _wild_state()
    assert L.attested_wildcard_names(st, ip) == ["digest.example.lab"]
    assert L.attested_wildcard_names(st, "10.10.0.9") == []


def test_vhost_enum_rechecks_attested_name_per_port_and_records_origin(monkeypatch):
    monkeypatch.setattr(RS, "load_wordlist", lambda name: ["www"])
    st, ip = _wild_state()
    t = f"{ip}:8080"
    p = L.params(st, "vhost_enum", t)
    assert p["attested"] == ["digest.example.lab"] and L.c_max(p) == (1 + 2 + 1 + L.short_cost("vhost_enum")) * L.RETRY_MULT
    pl = L.plan(st, "vhost_enum", t, p, {"passive": {}})
    hosts = [r["host"] for r in pl.spec["requests"]]
    assert "digest.example.lab" in hosts and len(hosts) <= L.c_max(p)
    default = {"status": 404, "body_head": "default server"}
    res = [{"rid": r["rid"], "resp": ({"status": 200, "body_head": "<title>Ghost</title>"}
                                      if r["host"] == "digest.example.lab" else default)}
           for r in pl.spec["requests"]]
    pl.apply(res)
    k = "http://digest.example.lab:8080"
    assert st.origins[k]["live"] and ("http_probe", k) in st.done
    assert ("service", f"{ip}:8080/http") in st.facts
    assert ("endpoint", "http://digest.example.lab:8080/") in st.facts
    assert k in L.targets(st, "tech_fingerprint")


def test_vhost_enum_same_as_default_on_port80_records_nothing(monkeypatch):
    monkeypatch.setattr(RS, "load_wordlist", lambda name: ["www"])
    st, ip = _wild_state()
    t = f"{ip}:80"
    pl = L.plan(st, "vhost_enum", t, L.params(st, "vhost_enum", t), {"passive": {}})
    pl.apply([{"rid": r["rid"], "resp": {"status": 404, "body_head": "default server"}} for r in pl.spec["requests"]])
    assert "http://digest.example.lab:80" not in st.origins


def test_vhost_enum_wordlist_hit_also_becomes_probed_origin(monkeypatch):
    monkeypatch.setattr(RS, "load_wordlist", lambda name: ["admin"])
    st, ip = _wild_state()
    t = f"{ip}:8080"
    pl = L.plan(st, "vhost_enum", t, L.params(st, "vhost_enum", t), {"passive": {}})
    res = [{"rid": r["rid"], "resp": ({"status": 200, "body_head": "<title>Admin</title>"}
                                      if r["host"] == "admin.example.lab" else {"status": 404, "body_head": "d"})}
           for r in pl.spec["requests"]]
    pl.apply(res)
    assert st.origins["http://admin.example.lab:8080"]["live"]
