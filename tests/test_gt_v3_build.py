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
