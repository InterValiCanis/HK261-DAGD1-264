"""Lam nong truoc oracle: 1 GET/app, cho log ngay cua Juice Shop xuat hien, dung TRUOC mark0 (ngoai do phu/chi phi)."""
import os, sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import pilot_v2 as PV  # noqa: E402

M = {"endpoints": [{"fqdn": "store.example.lab", "port": 443, "role": "shop", "scheme": "https", "via": "proxy"},
                   {"fqdn": "store.example.lab", "port": 443, "role": "shop", "scheme": "https", "via": "proxy"},
                   {"fqdn": "metrics.example.lab", "port": 3000, "role": "metrics", "scheme": "http", "via": "direct"}],
     "hosts": [{"app": "juice-shop", "role": "shop"}, {"app": "grafana", "role": "metrics"}]}


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def test_one_get_per_app_then_waits_for_dated_log():
    calls, ck = [], Clock()
    state = {"logs_polls": 0}

    def fetch(h, p, path, sc):
        calls.append((h, p, path, sc))
        if path == "/support/logs":
            state["logs_polls"] += 1
            body = "<li>access.log.2026-12-10</li>" if state["logs_polls"] >= 3 else "<ul></ul>"
            return {"status": 200, "body_head": body}
        return {"status": 200}

    r = PV.warm_up(M, fetch=fetch, sleep=ck.sleep, clock=ck)
    roots = [c for c in calls if c[2] == "/"]
    assert sorted(roots) == [("metrics.example.lab", 3000, "/", "http"), ("store.example.lab", 443, "/", "https")]
    assert calls.index(roots[-1]) < calls.index(("store.example.lab", 443, "/support/logs", "https"))
    assert r["ready"]["juice-shop"]["polls"] == 3
    assert r["n_requests"] == len(calls) == 5
    assert ck.t == 2 * PV.WARM_POLL_S + PV.WARM_SETTLE_S


def test_juice_shop_never_logs_is_fail_fast():
    ck = Clock()
    with pytest.raises(RuntimeError, match="access.log"):
        PV.warm_up(M, fetch=lambda *a: {"status": 200, "body_head": ""}, sleep=ck.sleep, clock=ck)


def test_no_juice_shop_only_root_requests():
    m = {"endpoints": [M["endpoints"][2]], "hosts": [M["hosts"][1]]}
    calls = []
    r = PV.warm_up(m, fetch=lambda *a: calls.append(a) or {"status": 302}, sleep=lambda s: None)
    assert calls == [("metrics.example.lab", 3000, "/", "http")] and r["ready"] == {}


def test_p4_run_warms_before_mark0_and_oracle():
    src = open(os.path.join(ROOT, "scripts", "p4_run.py"), encoding="utf-8").read()
    i_h, i_w, i_m, i_o = (src.index(k) for k in ("wait_healthy(m, t0)", "PV.warm_up(", "mark0 = PV.log_marks", "gt_oracle.run(out)"))
    assert i_h < i_w < i_m < i_o


def test_redirect_only_port_is_not_polled_t01_s1_confirm_failure():
    """Tai hien loi xac nhan lab t01-s1@s1: store:80 la proxy-redirect (Traefik 30x -> https). Truoc: poll /support/logs
    tren :80 (xep truoc :443) den het gio. Sau: chi poll endpoint phuc vu noi dung."""
    m = {"endpoints": [{"fqdn": "store.example.lab", "port": 80, "role": "shop", "scheme": "http", "via": "proxy-redirect"},
                       {"fqdn": "store.example.lab", "port": 443, "role": "shop", "scheme": "https", "via": "proxy"}],
         "hosts": [{"app": "juice-shop", "role": "shop"}]}
    calls, ck = [], Clock()

    def fetch(h, p, path, sc):
        calls.append((p, path))
        if p == 80:
            return {"status": 308, "location": f"https://{h}{path}", "body_head": ""}
        return {"status": 200, "body_head": "access.log.2026-12-10" if path == "/support/logs" else ""}

    r = PV.warm_up(m, fetch=fetch, sleep=ck.sleep, clock=ck)
    assert (80, "/support/logs") not in calls and (443, "/support/logs") in calls
    assert r["ready"]["juice-shop"]["url"] == "https://store.example.lab:443/support/logs"


def test_labhttp_head_reaches_serve_index_file_list_after_inline_css(tmp_path):
    """Tai hien lan xac nhan 2: /support/logs 200 nhung 'access.log' nam SAU 4 KiB (serve-index nhung style.css 4610 B
    + icon vao <style>). labhttp --head phai tra du than de thay ten tep."""
    import json, subprocess, threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    body = ("<html><head><style>" + "x" * 6500 + "</style></head><body><ul>"
            "<li><a href='/support/logs/access.log.2026-12-10'>access.log.2026-12-10</a></li></ul></body></html>").encode()

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cli = [sys.executable, os.path.join(ROOT, "scripts", "labhttp.py"), "http", "127.0.0.1",
               str(srv.server_address[1]), "/support/logs"]
        warm = json.loads(subprocess.run(cli + ["--head"], capture_output=True, text=True).stdout.splitlines()[-1])
        plain = json.loads(subprocess.run(cli, capture_output=True, text=True).stdout.splitlines()[-1])
    finally:
        srv.shutdown()
    assert body.index(b"access.log") > 4096
    assert warm["status"] == 200 and "access.log" in warm["body_head"]
    assert "body_head" not in plain                    # duong khong lam nong giu nguyen dau ra cu
