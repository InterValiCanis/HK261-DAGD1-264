"""Tinh tat dinh (P4 muc 1b): ham dung muc tieu/tham so/seed/hang doi crawl KHONG phu thuoc PYTHONHASHSEED,
va crawl BFS tren site tinh mau (fixture, http.server cuc bo) cho cung chuoi URL qua 10 hash seed."""
import json, os, subprocess, sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEEDS = range(10)

PLAN_SCRIPT = r"""
import json, sys
sys.path[:0] = [sys.argv[1] + "/src", sys.argv[1] + "/range/gen", sys.argv[1] + "/scripts"]
from reconf.lib import library as L, resources as RS
RS.nuclei_allowlist = lambda: {"groups": {"tech": {"requests": 3}, "exposure": {"requests": 3}}}
st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
names = ["shop", "api", "www", "blog", "admin", "metrics", "s3", "git", "mail", "dev", "ci", "docs"]
for i, n in enumerate(names):                      # chen theo thu tu KHONG sap xep
    st.add_name(f"{n}.example.lab", "dns", [f"10.10.0.{20 + i % 4}"])
    st.add_name(f"x{n}.example.lab", "ct")
for ip in ["10.10.0.23", "10.10.0.20", "10.10.0.53", "10.10.0.22", "10.10.0.21"]:
    st.ips.add(ip)
    st.ports[ip] = {443: "open", 80: "open", 8080: "open", 22: "closed", 3000: "open"}
for i, n in enumerate(names):
    for sch, p in (("https", 443), ("http", 8080)):
        k = L.okey(sch, f"{n}.example.lab", p)
        st.origins[k] = {"ip": f"10.10.0.{20 + i % 4}", "live": True}
        st.cands[k] = {f"/{c}{j}" for j in range(40) for c in "zqamk"} | {"/ftp/quarantine/j.url", "/ftp"}
        st.js[k] = {f"/js/{c}{j}.js" for j in range(30) for c in "zyx"}
        st.tech[k] = {"wordpress", "php", "node", "nginx"}
out = {}
env = {"passive": {"ct": {"fqdn": "ct", "ip": "1", "path": "/c"}, "pdns": {"fqdn": "p", "ip": "1", "path": "/p"}}}
for a in L.ORDER:
    ts = L.targets(st, a)
    rows = []
    for t in ts[:6]:
        p = L.params(st, a, t)
        try:
            sp = L.plan(st, a, t, p, env).spec
        except Exception as e:  # noqa: BLE001
            sp = {"error": type(e).__name__}
        rows.append([t, json.dumps(p, sort_keys=True, default=sorted), json.dumps(sp, sort_keys=True, default=sorted)])
    out[a] = {"targets": ts, "rows": rows}
print(json.dumps(out, sort_keys=True))
"""

CRAWL_SCRIPT = r"""
import functools, http.server, json, sys, threading
sys.path[:0] = [sys.argv[1] + "/src", sys.argv[1] + "/scripts"]
import attack_worker as W
h = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[2])
h.log_message = lambda *a, **k: None
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), h)
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]
seeds = ["/"] + sorted({"/ftp/", "/p/7.html", "/p/3.html", "/zz.html", "/p/120.html"})
spec = {"origin": {"scheme": "http", "host": "127.0.0.1", "port": port, "connect": "127.0.0.1"},
        "seeds": seeds, "max_depth": 3}
r = W.do_crawl(spec, W.Meter(100))
srv.shutdown()
print(json.dumps({"pages": [[p["path"], p["depth"], p["resp"].get("status"), p["resp"].get("length")]
                            for p in r["pages"]], "js": r["js"], "ext": r["ext"]}))
"""


def _run(script, seed, *args):
    env = dict(os.environ, PYTHONHASHSEED=str(seed), PYTHONUTF8="1")
    r = subprocess.run([sys.executable, "-c", script, ROOT, *args], capture_output=True, text=True, env=env,
                       timeout=180)
    assert r.returncode == 0, r.stderr[-2000:]
    return r.stdout.strip().splitlines()[-1]


def test_targets_params_plans_independent_of_hash_seed():
    if not os.path.exists(os.path.join(ROOT, "exports", "p4", "wordlists.json")):
        pytest.skip("chua build wordlist")
    outs = {s: _run(PLAN_SCRIPT, s) for s in SEEDS}
    base = outs[0]
    assert json.loads(base)["crawl_deep"]["targets"]
    bad = [s for s, o in outs.items() if o != base]
    assert not bad, f"khac theo PYTHONHASHSEED: {bad}"


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    """>100 trang (vuot cap crawl), link trong moi trang theo thu tu khong sap xep, thu muc liet ke kieu /ftp."""
    d = tmp_path_factory.mktemp("site")
    (d / "p").mkdir()
    (d / "ftp").mkdir()
    (d / "ftp" / "quarantine").mkdir()
    for n in ("a.md", "b.bak", "z.kdbx"):
        (d / "ftp" / n).write_text(n, encoding="utf-8")
    for n in ("j1.url", "j2.url"):
        (d / "ftp" / "quarantine" / n).write_text(n, encoding="utf-8")
    links = lambda ids: "".join(f'<a href="/p/{i}.html">{i}</a>' for i in ids)  # noqa: E731
    (d / "index.html").write_text("<html>" + links([150, 3, 77, 12, 140, 1]) + '<a href="/ftp/">ftp</a>'
                                  '<script src="/m.js"></script><a href="http://other.lab/x">x</a></html>',
                                  encoding="utf-8")
    for i in range(160):
        nxt = [(i * 7 + k * 13) % 160 for k in range(5)]
        (d / "p" / f"{i}.html").write_text("<html>" + links(nxt) + "</html>", encoding="utf-8")
    return str(d)


@pytest.mark.slow
def test_crawl_deep_same_url_sequence_across_hash_seeds(site):
    outs = {s: _run(CRAWL_SCRIPT, s, site) for s in SEEDS}
    base = json.loads(outs[0])
    assert len(base["pages"]) == 100                     # cham cap
    assert any(p[0] == "/ftp/quarantine/" for p in base["pages"])
    bad = [s for s, o in outs.items() if o != outs[0]]
    assert not bad, f"chuoi URL crawl khac theo PYTHONHASHSEED: {bad}"


def test_labhttp_flags_body_shorter_than_declared_content_length():
    """Tai hien offline co che lech o canary t01-s1: muc tieu khai Content-Length lon hon than (9624 vs 9596) roi
    dong ket noi. Client nhan than ngan ma KHONG loi -> phai danh dau short=True de log chung minh duoc."""
    import socket, threading
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    from labhttp import fetch
    body = b'<ul id="files"><li><a href="/ftp/quarantine/j.url">j</a></li></ul></html>'

    def serve(s, extra):
        c, _ = s.accept()
        c.recv(65536)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % (len(body) + extra)
                  + body)
        c.close()

    for extra, short in ((28, True), (0, False)):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen()
        threading.Thread(target=serve, args=(s, extra), daemon=True).start()
        r = fetch("http", "127.0.0.1", s.getsockname()[1], "/ftp/quarantine", head=262144)
        s.close()
        assert r["status"] == 200 and r["length"] == len(body)
        assert r["declared_length"] == len(body) + extra and r["short"] is short
