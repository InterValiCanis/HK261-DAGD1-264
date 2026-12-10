"""Fixture site cuc bo (stdlib, 127.0.0.1) cho action vong 1: cay HTML sau 7 tang re 6 nhanh (> 500 trang), trang JSON
co _links/routes, thu muc liet ke /files/ (250 muc, 12 thu muc con liet ke, moi thu muc con co 1 thu muc chau liet ke).
run_all(): chay crawl_deep_large + dirlist_expand qua library.plan + worker that -> dict tom tat (de so tat dinh)."""
import hashlib, http.server, json, os, sys, threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts")]
import attack_worker as W  # noqa: E402
from reconf.lib import library as L  # noqa: E402

HOST = "site.example.lab"


def listing(path, names):
    rows = "".join(f'<a href="{n}">{n}</a>\n' for n in names)
    return f"<html><head><title>Index of {path}</title></head><body><h1>Index of {path}</h1>{rows}</body></html>"


def page(path):
    if path == "/":
        return 200, "text/html", '<a href="/t/0">t</a> <a href="/api/index.json">api</a> <a href="/files/">f</a>'
    if path.startswith("/t/"):
        segs = path[3:].split("/")
        if len(segs) > 7:
            return 404, "text/plain", "nf"
        kids = "".join(f'<a href="{path}/{i}">{i}</a>' for i in range(6))
        return 200, "text/html", f"<html>{kids}</html>"
    if path == "/api/index.json":
        return 200, "application/json", json.dumps({
            "_links": {"self": {"href": "/api/index.json"}, "users": {"href": "/api/users"}},
            "routes": {"/wp/v2/posts": {"methods": ["GET"]}, "/wp/v2/pages": {}},
            "items": [{"link": "/api/items/1"}, {"url": "http://other.example.lab/x"}]})
    if path in ("/api/users", "/api/items/1", "/wp/v2/posts", "/wp/v2/pages"):
        return 200, "application/json", "{}"
    if path == "/files/":
        names = sorted([f"f{i:03d}.txt" for i in range(238)] + [f"d{i:02d}/" for i in range(12)])  # nhu autoindex
        return 200, "text/html", listing(path, names)
    if path.startswith("/files/d") and path.endswith("/"):
        segs = path.strip("/").split("/")
        if len(segs) == 2:
            return 200, "text/html", listing(path, ["a.txt", "b.txt", "sub/"])
        if len(segs) == 3:
            return 200, "text/html", listing(path, ["deep.txt"])
    if path.startswith("/files/"):
        return 200, "text/plain", "x"
    return 404, "text/plain", "nf"


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        st, ct, body = page(self.path.split("?")[0])
        b = body.encode()
        self.send_response(st)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def serve():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def state_for(port):
    st = L.State("example.lab", "10.10.0.53", ["127.0.0.0/8"])
    k = L.okey("http", HOST, port)
    st.origins[k] = {"ip": "127.0.0.1", "live": True}
    return st, k


def run_action(st, k, action):
    p = L.params(st, action, k)
    pl = L.plan(st, action, k, p, {"passive": {}})
    m = W.Meter(pl.spec["cap"])
    res = W.KINDS[pl.spec["kind"]](pl.spec, m)
    pl.apply(res)
    return p, pl, m, res


def run_all():
    srv = serve()
    port = srv.server_address[1]
    try:
        st, k = state_for(port)
        p1, pl1, m1, r1 = run_action(st, k, "crawl_deep_large")
        L.record_http(st, "cd_generic", k, "/files/", {"status": 200, "body_head": page("/files/")[2]})
        p2, pl2, m2, r2 = run_action(st, k, "dirlist_expand")
    finally:
        srv.shutdown()
    seq1 = [x["path"] for x in r1["pages"]]
    seq2 = [x["path"] for x in r2["pages"]]
    return {"crawl": {"sent": m1.sent, "cmax": L.c_max(p1), "n": len(seq1),
                      "max_depth": max(x["depth"] for x in r1["pages"]), "sha": hashlib.sha256("\n".join(seq1).encode()).hexdigest(),
                      "paths": seq1},
            "dirlist": {"sent": m2.sent, "cmax": L.c_max(p2), "n": len(seq2), "levels": sorted({x["level"] for x in r2["pages"]}),
                        "subdirs": r2["subdirs"], "sha": hashlib.sha256("\n".join(seq2).encode()).hexdigest(),
                        "paths": seq2, "dir_entries": [len(d["entries"]) for d in p2["dirs"]]},
            "facts": sorted("|".join(x).replace(f":{port}", ":P") for x in st.facts)}


if __name__ == "__main__":
    r = run_all()
    print(json.dumps({"crawl": r["crawl"]["sha"], "dirlist": r["dirlist"]["sha"],
                      "facts": hashlib.sha256("\n".join(r["facts"]).encode()).hexdigest()}))
