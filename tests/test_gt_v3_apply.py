"""Nhat ky dac ta A-E (scripts/gt_v3_apply.py): phan tang lai, exposure theo tag co nguon, bang header (offline)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "range", "gen")]
import gt_v3_apply as AP  # noqa: E402
from v2 import generate as gen  # noqa: E402

SRC, HDR, RULES = AP.load_inputs()


def _o(m, app, via=None):
    return next(o for o in AP.R.origins(m) if o["app"] == app and (via is None or o["via"] == via))


def test_grafana_ui_auth_from_middleware_and_console_neutral():
    m = gen.resolve("t01", 1)
    g = AP.R.origin_key(_o(m, "grafana"))
    con = next(o for o in AP.R.origins(m) if o["app"] == "minio" and o.get("port_name") == "console")
    ref = next(it["ref"] for it in SRC["apps"]["grafana"] if it["pattern"] == "/admin")
    rows = [{"origin": g, "app": "grafana", "path": "/admin", "pattern": "/admin", "tier": "main", "reason": "x",
             "ref": "grafana " + ref, "oracle_status": 302, "oracle_location": "/"},
            {"origin": g, "app": "grafana", "path": "/login", "pattern": "/login", "tier": "main", "reason": "x",
             "ref": "grafana pkg/api/api.go:85", "oracle_status": 200, "oracle_location": None},
            {"origin": AP.R.origin_key(con), "app": "minio", "path": "/", "pattern": "/", "tier": "undetermined",
             "reason": "no_server_log", "ref": "r"}]
    out, rep = AP.retier(rows, m, SRC)
    assert out[0]["tier"] == "auth_only" and "reqOrgAdmin" in out[0]["reason"] and out[0]["tier_v3_raw"][0] == "main"
    assert out[1]["tier"] == "main"
    assert out[2]["tier"] == "neutral" and "minio console" in out[2]["reason"]
    assert rep["rows"] == 2 and rep["agree"] == 1 and rep["mismatch"][0]["path"] == "/admin"   # Location '/' != /login


def test_tag_exposure_requires_own_src_and_metrics_main():
    o = "https://store.example.lab:443"
    row = lambda p, st: {"origin": o, "app": "juice-shop", "path": p, "oracle_status": st, "evidence": {}}
    eps = {(o, "/metrics"): row("/metrics", 200), (o, "/ftp"): row("/ftp", 200), (o, "/api-docs"): row("/api-docs/", 404)}
    tags = {(o, "/metrics"): {"tags": {"metrics_unauth"}, "src": "routes/metrics.ts"},
            (o, "/ftp"): {"tags": {"dir_listing"}, "src": None},
            (o, "/api-docs"): {"tags": {"api_docs"}, "src": "swagger.yml"}}
    facts, nosrc, not_main = AP.tag_exposures(eps, tags, RULES)
    assert set(facts) == {"metrics_unauth:https://store.example.lab/metrics"}
    assert nosrc == ["dir_listing:https://store.example.lab/ftp"] and not_main == []


def test_header_table_chain_proxy_waf_direct():
    m = gen.resolve("t02", 1)                       # nginx proxy (tokens on) + WAF truoc WordPress; phpMyAdmin direct
    assert AP.expected_headers(m, _o(m, "wordpress"), HDR).keys() == {"server", "x-powered-by"}
    assert "proxy nginx" in AP.expected_headers(m, _o(m, "wordpress"), HDR)["server"]
    assert AP.expected_headers(m, _o(m, "phpmyadmin"), HDR).keys() == {"server", "x-powered-by"}
    m1 = gen.resolve("t01", 1)                      # traefik + WAF truoc Juice: Express khong phien ban, WAF Server: nginx
    assert AP.expected_headers(m1, _o(m1, "juice-shop"), HDR) == {}
    m3 = gen.resolve("t03", 1)                      # caddy, khong emitter co phien ban
    assert all(AP.expected_headers(m3, o, HDR) == {} for o in AP.R.origins(m3))
