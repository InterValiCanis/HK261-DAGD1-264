"""Tran than chung: moi quyet dinh (oracle / bo cham / attacker) dua tren than day du toi BODY_CAP = 256 KiB, co co
truncated khi vuot; chi ban LUU LOG bi cat. Goc: lan xac nhan 2 (serve-index cua Juice Shop nhung ~7 KB CSS truoc danh
sach tep -> 'access.log' nam ngoai 4 KiB)."""
import http.server
import json
import os
import secrets
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import labhttp  # noqa: E402
import attack_worker as AW  # noqa: E402
import gt_oracle  # noqa: E402
from reconf import classify as Q1  # noqa: E402
from reconf.lib import library as L  # noqa: E402

CSS = "/* serve-index style.css + icon base64 */" + ("a{b:c}" * 1200)            # ~7 KB truoc danh sach tep
FILES = ["access.log.2026-12-10", "acquisitions.md", "coupons_2013.md.bak", "eastere.gg", "incident-support.kdbx",
         "legal.md", "package.json.bak", "quarantine/"]


def serve_index_page(path):
    lis = "".join(f'<li><a href="{path.rstrip("/")}/{f}" class="icon">{f}</a></li>' for f in FILES)
    return (f'<!DOCTYPE html><html><head><title>listing directory {path}</title><style>{CSS}</style></head>'
            f'<body class="directory"><div id="wrapper"><h1>~{path}</h1><ul id="files" class="view-tiles">{lis}'
            f'</ul></div></body></html>').encode()


SHELL = "<html><head><title>OWASP Juice Shop</title>" + ("<!-- pad -->" * 400) + "</head><body>"   # > 4 KiB chung


@pytest.fixture(scope="module")
def srv():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            p = self.path
            if p in ("/ftp", "/ftp/", "/support/logs"):
                body = serve_index_page(p)
            elif p == "/real-page":                       # trang that: 4 KiB dau GIONG soft-404, khac phia sau
                body = (SHELL + "<main>Order history: 3 orders</main></body></html>").encode()
            elif p == "/big":
                body = b"x" * (Q1.BODY_CAP + 10)
            else:                                         # soft-404 SPA: cung vo, khac token sau 4 KiB
                body = (SHELL + f"<app-root nonce='{secrets.token_hex(8)}'></app-root></body></html>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s.server_address[1]
    s.shutdown()


def _get(port, path):
    return labhttp.fetch("http", "127.0.0.1", port, path, "store.example.lab")      # mac dinh = tran chung


def test_caps_are_shared_constants():
    assert labhttp.BODY_CAP == Q1.BODY_CAP == Q1.HEAD_CMP == L.BODY_CAP == 256 * 1024
    assert labhttp.DOC_CAP == L.DOC_CAP == labhttp.MAX_BODY
    assert labhttp.LOG_HEAD == gt_oracle.LOG_HEAD
    assert AW.BODY_CAP == labhttp.BODY_CAP and AW.DOC_CAP == labhttp.DOC_CAP


def test_listing_with_7kb_css_detected_and_fully_extracted(srv):
    for path in ("/ftp/", "/support/logs"):
        r = _get(srv, path)
        assert len(serve_index_page(path)) > 7000 and r["truncated"] is False
        want = sorted(f"{path.rstrip('/')}/{f}" for f in FILES)
        assert Q1.is_listing(r) and AW.is_listing(r)                                # oracle + attacker
        assert sorted(Q1.listing_entries(r["body_head"], path)) == want
        assert sorted(AW.listing_entries(r["body_head"], path)) == want
        assert "access.log" in r["body_head"]                                        # lam nong
        assert "dir_listing" in L.exposures_of(path, r)                              # exposure attacker


def test_soft404_differing_after_4096_classified_correctly(srv):
    origin = f"http://store.example.lab:{srv}"
    tok = "nx-" + secrets.token_hex(5)
    samples = [(origin + "/" + tok + s, tok, _get(srv, "/" + tok + s))
               for s in Q1.nx_suffixes("nx-" + secrets.token_hex(5))]
    fp = Q1.fingerprint(samples)
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/16"])
    st.fps[origin] = fp
    for p in ("/admin", "/api/x", "/random-" + secrets.token_hex(3)):
        r = _get(srv, p)
        assert Q1.classify(r, origin + p, fp).label == "soft404"
        assert L.record_http(st, "cd_generic", origin, p, r).label == "soft404"
    real = _get(srv, "/real-page")
    assert real["body_head"][:4096] == samples[0][2]["body_head"][:4096]             # 4 KiB dau trung nhau
    assert Q1.classify(real, origin + "/real-page", fp).label == "exists"
    assert L.record_http(st, "cd_generic", origin, "/real-page", real).label == "exists"


def test_truncated_flag_beyond_cap(srv):
    r = _get(srv, "/big")
    assert r["truncated"] is True and len(r["body_head"]) == Q1.BODY_CAP and r["length"] == Q1.BODY_CAP + 10


def test_oracle_keeps_full_body_for_decisions_but_logs_short(tmp_path, monkeypatch):
    big = "<html>" + CSS + "<ul id=\"files\"><li><a href=\"/ftp/x.md\">x</a></li></ul></html>"
    o = gt_oracle.Oracle.__new__(gt_oracle.Oracle)
    o.odir, o.phase, o.requests = str(tmp_path), 0, 0

    def fake_sh(args, check=True):
        if "gt_oracle_worker.py" in " ".join(args):
            json.dump({"results": {"r1": {"status": 200, "body_head": big}}, "requests": 1, "seconds": 0.1},
                      open(tmp_path / "res_1.json", "w", encoding="utf-8"))
    monkeypatch.setattr(gt_oracle, "sh", fake_sh)
    res = o.run([{"rid": "r1"}])
    assert res["r1"]["body_head"] == big                                             # quyet dinh: day du
    logged = json.load(open(tmp_path / "res_1.json", encoding="utf-8"))
    assert len(logged["results"]["r1"]["body_head"]) == gt_oracle.LOG_HEAD and logged["log_body_head"] == 4096


def test_oracle_listing_truncated_by_proxy_refetched_from_backend():
    """Tai hien kiem thanh phan 'oracle' (lan 2): qua proxy /support/logs chi toi 7879/8921 byte -> danh sach tep mat
    ngau nhien -> GT dao dong (116 vs 114 endpoint). Oracle lay lai trang tu backend -> muc day du, tat dinh."""
    full = serve_index_page("/support/logs").decode()
    cut = full[:7000]                                           # proxy huy som: con title + CSS, mat danh sach
    v = {"resp": {"status": 200, "body_head": cut, "length": 7000, "declared_length": len(full) + 30, "short": True},
         "cand": {"id": "c1", "origin": "https://store.example.lab:443", "path": "/support/logs"}}
    assert Q1.is_listing(v["resp"]) and not Q1.listing_entries(cut, "/support/logs")
    calls, audits = [], []

    def run(reqs):
        calls.extend(reqs)
        return {reqs[0]["rid"]: {"status": 200, "body_head": full, "length": len(full), "short": True}}
    cfg = {"backend": {"scheme": "http", "connect": "10.11.0.153", "port": 8000, "host": "store.example.lab"}}
    src = gt_oracle.listing_source(v, cfg, run, lambda **kw: audits.append(kw))
    assert calls[0]["connect"] == "10.11.0.153" and calls[0]["port"] == 8000
    assert "/support/logs/access.log.2026-12-10" in Q1.listing_entries(src["body_head"], "/support/logs")
    assert audits[0]["source"] == "backend" and audits[0]["entries_front"] == 0
    assert gt_oracle.listing_source(v, cfg, run) is src and len(calls) == 1          # nho ket qua, 1 request
    # khong bi cat -> dung front, khong hoi backend
    v2 = {"resp": {"status": 200, "body_head": full, "short": False}, "cand": dict(v["cand"], id="c2")}
    assert gt_oracle.listing_source(v2, cfg, run) is v2["resp"] and len(calls) == 1
