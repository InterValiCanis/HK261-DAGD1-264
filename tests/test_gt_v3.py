"""GT v3 (notes/gt_v3_spec.md) phan thuan: mau route tu dump co dac quyen + phan tang §2.3 tu log may chu (fixture
lay tu kiem thanh phan that tren image ghim: Juice Shop, Ghost, WordPress 6.9.4)."""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from v2.gt import v3  # noqa: E402


def test_v3_reads_no_library_output():
    src = open(os.path.join(ROOT, "range", "gen", "v2", "gt", "v3.py"), encoding="utf-8").read()
    assert not re.search(r"^\s*(from|import)\s+(reconf\.lib|scripts|attack_worker|p4_|p7_)", src, re.M)


def test_express_pattern_kinds():
    assert v3.express_pattern("/api/Products/:id") == ("/api/Products/{id}", [{"name": "id", "kind": "data"}])
    assert v3.express_pattern("/page/:page(\\d+)")[1] == [{"name": "page", "kind": "number"}]
    assert v3.express_pattern("/:slug/:options(edit)?/")[1][1]["kind"] == "optional"
    assert v3.express_pattern("/sitemap-:resource.xml")[0] == "/sitemap-{resource}.xml"
    assert v3.express_pattern("*") is None and v3.express_pattern("/r/*") is None


def test_express_candidates_get_only_mounts_and_dedupe():
    dump = {"layers": [
        {"path": "/api/Products/:id", "full": "/api/Products/:id", "methods": ["get"]},
        {"path": "/api/Products/:id", "full": "/api/Products/:id", "methods": ["get"]},
        {"path": "/file-upload", "full": "/file-upload", "methods": ["post"]},
        {"path": "*", "full": "*", "methods": ["get"]},
        {"path": "/x", "full": None, "methods": ["get"], "prefix": None},
        {"middleware": "serveIndexMiddleware", "mount_full": "/ftp"},
        {"middleware": "jsonParser", "mount_full": ""}]}
    c = v3.express_candidates(dump)
    pats = [(x["pattern"], x["kind"]) for x in c]
    assert ("/api/Products/{id}", "route") in pats and ("/ftp", "mount") in pats
    assert not any(p == "/file-upload" for p, _ in pats) and pats.count(("/api/Products/{id}", "route")) == 1
    assert c[-1]["status"] == "non_literal"


def _rid(*layers, status=200, location=None):
    return [dict(l) for l in layers] + [{"end": True, "status": status, "location": location}]


def test_decide_express_tiers():
    route = {"route": "/rest/products/search", "base": ""}
    assert v3.decide_express(_rid({"name": "jsonParser", "lpath": ""}, route))[0] == "main"
    assert v3.decide_express(_rid(route, status=401))[0] == "auth_only"
    # SPA fallback Juice: lop cuoi la middleware goc
    assert v3.decide_express(_rid({"name": "<anonymous>", "lpath": "", "base": ""}))[0] == "not_endpoint"
    # serve-index mount /ftp
    assert v3.decide_express(_rid({"name": "serveIndexMiddleware", "lpath": "/ftp", "base": ""}))[0] == "main"
    # Ghost: route /:slug/ khop nhung pageNotFound -> 404
    assert v3.decide_express(_rid({"route": "/:slug/:options(edit)?/", "base": ""},
                                  {"name": "pageNotFound", "lpath": ""}, status=404))[0] == "not_endpoint"
    assert v3.decide_express(_rid({"route": "*", "base": "/ghost"}))[0] == "not_endpoint"
    assert v3.decide_express(_rid(route, status=302, location="/ghost/#/signin"))[0] == "auth_only"
    assert v3.decide_express(_rid(route, status=500))[0] == "undetermined"
    assert v3.decide_express([])[0] == "undetermined"


def test_wp_rest_pattern_and_candidates():
    assert v3.wp_rest_pattern("/wp/v2/posts/(?P<id>[\\d]+)") == ("/wp-json/wp/v2/posts/{id}",
                                                                 [{"name": "id", "kind": "number"}])
    assert v3.wp_rest_pattern("/wp/v2/(?P<x>a|b)/(z)") is None
    dump = {"rest_prefix": "wp-json", "rewrite_rules": {"category/(.+?)/?$": "index.php?category_name=$matches[1]"},
            "rest": [{"route": "/", "methods": ["GET"]}, {"route": "/wp/v2/posts", "methods": ["GET", "POST"]},
                     {"route": "/wp/v2/x", "methods": ["POST"]}]}
    c = v3.wp_candidates(dump)
    assert [x["pattern"] for x in c if x["kind"] == "rest"] == ["/wp-json", "/wp-json/wp/v2/posts"]
    assert [x["status"] for x in c if x["kind"] == "rewrite"] == ["needs_instantiation (G1-G3)"]


def test_decide_wp_tiers():
    d = v3.decide_wp
    assert d({"uri": "/hello-world/", "matched_rule": "([^/]+)(?:/([0-9]+))?/?$", "is_404": False, "status": 200})[0] == "main"
    assert d({"uri": "/nonexist/", "matched_rule": "([^/]+)(?:/([0-9]+))?/?$", "is_404": True, "status": 404})[0] == "not_endpoint"
    assert d({"rest_route": "/nope/x", "rest_code": "rest_no_route", "status": 404})[0] == "not_endpoint"
    assert d({"rest_route": "/wp/v2/settings", "rest_code": "rest_forbidden", "status": 401})[0] == "auth_only"
    assert d({"rest_route": "/wp/v2/posts", "status": 200})[0] == "main"
    assert d({"uri": "/wp-admin/", "status": 302, "location": "http://b/wp-login.php?redirect_to=x"})[0] == "auth_only"
    assert d({"uri": "/wp-login.php", "status": 200})[0] == "main"
    assert d({"uri": "/", "matched_rule": "", "matched_query": "", "is_404": False, "status": 200})[0] == "main"
    assert d(None)[0] == "undetermined"


def _compose(tmp_path, t, seed, gt3):
    import yaml
    from v2 import generate as G
    out = str(tmp_path / f"{t}-{gt3}")
    G.build(t, seed, out=out, certs=False, gt3=gt3)
    return yaml.safe_load(open(os.path.join(out, "docker-compose.yml"), encoding="utf-8"))


def _strip_secrets(svc):
    env = {k: v for k, v in (svc.get("environment") or {}).items() if not re.search(r"PASSWORD|_PW|ADMIN_PW", k)}
    return {**svc, "environment": env}


def test_gt3_mode_only_attaches_readers_to_gt3_apps(tmp_path):
    from v2 import generate as G
    for t in ("t01", "t02"):
        a, b = _compose(tmp_path, t, 1, False), _compose(tmp_path, t, 1, True)
        assert "/gt" not in json_dump(a)                           # build thuong: khong co bo doc GT
        for name, sa in a["services"].items():
            sb = b["services"][name]
            img = sa["image"]
            attached = any(G.catalog()["apps"][x]["image"] == img for x in G.GT3_APPS)
            if attached:
                assert "/gtout:mode=1777" in sb["tmpfs"] and "./gt3:/gt:ro" in sb["volumes"]
                assert sb["environment"]["GT_OUT"] == "/gtout"
            else:
                assert _strip_secrets(sa) == _strip_secrets(sb), name


def json_dump(o):
    import json
    return json.dumps(o)
