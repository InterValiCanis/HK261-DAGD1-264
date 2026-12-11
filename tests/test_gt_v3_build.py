"""Driver 21c (scripts/gt_v3_build.py): doc log proxy 3 loai + quyet dinh §2.3 tren fixture (khong Docker)."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import gt_v3_build as GB  # noqa: E402


def _write(tmp, lines):
    d = tmp / "logs" / "proxy"
    d.mkdir(parents=True)
    (d / "access.log").write_text("\n".join(json.dumps(x) for x in lines) + "\nnot json\n", encoding="utf-8")


def test_proxy_records_three_formats(tmp_path):
    for app, line, want in (
            ("nginx", {"gt_rid": "gt3-a", "status": 200, "upstream_status": "502, 404"}, 404),
            ("traefik", {"request_X-Gt-Rid": "gt3-a", "DownstreamStatus": 403, "OriginStatus": 403}, 403),
            ("caddy", {"request": {"headers": {"X-Gt-Rid": ["gt3-a"]}}, "status": 200}, 200)):
        p = tmp_path / app
        _write(p, [line, {"gt_rid": "mount", "status": 200}])
        r = GB.proxy_records({"proxy": {"app": app}}, str(p))
        assert list(r) == ["gt3-a"] and r["gt3-a"]["upstream_status"] == want


def test_decide_priority_waf_then_app_log_then_proxy():
    o_proxy, o_direct = {"via": "proxy"}, {"via": "direct"}
    c = {"path": "/x", "source": "S"}
    waf = {"gt3-a": {"blocked": True, "http_code": 403}}
    assert GB.decide("juice-shop", o_proxy, c, "gt3-a", {}, {}, waf)[0] == "waf_protected"
    log = {"gt3-b": [{"route": "/x", "base": ""}, {"end": True, "status": 200}]}
    assert GB.decide("juice-shop", o_proxy, c, "gt3-b", log, {}, {})[0] == "main"
    assert GB.decide("prometheus", o_proxy, c, "gt3-c", {}, {"gt3-c": {"upstream_status": 404}}, {})[0] == "not_endpoint"
    assert GB.decide("prometheus", o_proxy, c, "gt3-c", {}, {"gt3-c": {"upstream_status": 502}}, {})[0] == "undetermined"
    assert GB.decide("minio", o_direct, c, "gt3-d", {}, {}, {})[:2] == ("undetermined", "no_server_log (direct, app khong co log)")
    assert GB.decide("phpmyadmin", o_direct, c, "gt3-e", {"/x": [200]}, {}, {})[0] == "main"
    assert GB.decide("nginx", {"via": "proxy-default"}, c, "gt3-f", {}, {"gt3-f": {"status": 200, "upstream_status": None}},
                     {})[0] == "main"


def test_decide_minio_trace_funcname():
    o = {"via": "direct", "port_name": "api"}
    c = {"path": "/minio/health/live", "source": "S", "port_name": "api"}
    tr = {"gt3-m": {"funcname": "health.Liveness", "status": 200}, "gt3-u": {"funcname": "<unknown>", "status": 307}}
    assert GB.decide("minio", o, c, "gt3-m", tr, {}, {})[0] == "main"
    assert GB.decide("minio", o, c, "gt3-u", tr, {}, {})[0] == "not_endpoint"
    oc = {"via": "direct", "port_name": "console"}
    assert GB.decide("minio", oc, dict(c, port_name="console"), "gt3-x", tr, {}, {})[1].startswith(
        "no_server_log (minio console")


def test_exposures_section3_tags_status_and_not_applicable():
    rules = GB.R.load_exposure_rules()
    o = "https://store.example.lab:443"
    row = lambda p, st, rid, app="juice-shop": {"origin": o, "app": app, "path": p, "oracle_status": st, "rid": rid}
    endpoints = {(o, "/ftp"): row("/ftp", 200, "r1"), (o, "/support/logs"): row("/support/logs", 200, "r2"),
                 (o, "/api-docs"): row("/api-docs/", 200, "r3"), (o, "/metrics"): row("/metrics", 200, "r4"),
                 (o, "/rest/admin/application-version"): row("/rest/admin/application-version", 500, "r5")}
    tags = {(o, "/ftp"): {"tags": {"dir_listing"}, "src": "s"}, (o, "/support/logs"): {"tags": {"dir_listing"}, "src": "s"},
            (o, "/api-docs"): {"tags": {"api_docs"}, "src": "s"}, (o, "/metrics"): {"tags": {"metrics_unauth"}, "src": "s"},
            (o, "/rest/admin/application-version"): {"tags": {"version_disclosure"}, "src": "s"},
            (o, "/encryptionkeys"): {"tags": {"dir_listing"}, "src": "s"}}
    logs = {"r1": [{"name": "serveIndexMiddleware"}], "r2": [{"name": "serveStatic"}]}
    facts, st = GB.exposures(endpoints, tags, lambda k: logs, rules)
    u = "https://store.example.lab"                                        # endpoint_url bo cong mac dinh
    vals = {f["value"] for f in facts}
    assert vals == {f"dir_listing:{u}/ftp", f"api_docs:{u}/api-docs"}      # /support/logs: khong qua serve-index; 500
    assert st["chua_ap_dung_duoc"]["metrics_unauth"]["skipped"] == [f"{u}/metrics"]
    assert "version_disclosure#header" in st["chua_ap_dung_duoc"]
    assert st["tagged_not_main_v3"] == [f"{u}/encryptionkeys"]
