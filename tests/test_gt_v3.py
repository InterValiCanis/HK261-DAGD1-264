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
    assert v3.decide_express(_rid(route, status=500))[0] == "main"          # §2.3: route cu the khop (log app)
    # Ghost '/': route '/' khop, handler NOI BO cua route (collectionController, lpath null) xu ly -> van la route
    assert v3.decide_express(_rid({"name": "jsonParser", "lpath": "", "base": ""}, {"route": "/", "base": ""},
                                  {"name": "collectionController", "lpath": None, "route": None}))[0] == "main"
    assert v3._tier(True, 502, None, "x", app_log=False)[0] == "undetermined"
    assert v3._tier(True, 400, None, "x", app_log=False)[0] == "main"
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
            if sa["image"] in _proxy_images():                 # Traefik/Caddy: chi khac co log (nginx: xem test duoi)
                _assert_proxy_only_logs(sa, sb, tmp_path, t)
                continue
            if attached:
                assert "/gtout:mode=1777" in sb["tmpfs"] and "./gt3:/gt:ro" in sb["volumes"]
                assert sb["environment"]["GT_OUT"] == "/gtout"
            else:
                assert _strip_secrets(sa) == _strip_secrets(sb), name


def json_dump(o):
    import json
    return json.dumps(o)


def _proxy_images():
    from v2 import generate as G
    a = G.catalog()["apps"]
    return {a[x]["image"] for x in ("traefik", "caddy")}     # nginx proxy dung chung image voi site tinh


def _assert_proxy_only_logs(sa, sb, tmp_path, t):
    """G5: proxy build gt3 CHI khac build thuong o cau hinh log (Traefik: giu header X-Gt-Rid)."""
    ca, cb = list(sa.get("command") or []), list(sb.get("command") or [])
    extra = [x for x in cb if x not in ca]
    assert [x for x in ca if x not in cb] == [] and all(x.startswith("--accesslog.") for x in extra)


def test_gt3_manifest_identical_and_nginx_conf_differs_only_in_log(tmp_path):
    from v2 import generate as G
    for t in ("t02", "t01", "t03"):
        oa, ob = str(tmp_path / f"{t}a"), str(tmp_path / f"{t}b")
        _, ma, ha = G.build(t, 1, out=oa, certs=False)
        _, mb, hb = G.build(t, 1, out=ob, certs=False, gt3=True)
        assert ha == hb and open(os.path.join(oa, "resolved_manifest.json"), "rb").read() == \
            open(os.path.join(ob, "resolved_manifest.json"), "rb").read()
        pa, pb = os.path.join(oa, "proxy"), os.path.join(ob, "proxy")
        for f in sorted(os.listdir(pa)):
            la = open(os.path.join(pa, f), encoding="utf-8").read().splitlines()
            lb = open(os.path.join(pb, f), encoding="utf-8").read().splitlines()
            diff = [(x, y) for x, y in zip(la, lb) if x != y]
            assert len(la) == len(lb) and all(x.startswith("log_format") and "upstream_status" in y for x, y in diff), (t, f)
            if ma["proxy"]["app"] == "nginx":
                assert len(diff) == 1


def test_param_map_rows_have_source_and_min_pk_sql():
    import yaml
    d = yaml.safe_load(open(os.path.join(ROOT, "range", "catalog", "gt", "v3_params.yaml"), encoding="utf-8"))
    for app, v in d.items():
        assert "@sha256:" in v["image"]
        for r in v.get("rows", []):
            assert r["pattern"].startswith("/") and "{" + r["param"] + "}" in r["pattern"] and re.search(r":\d+", r["ref"])
            assert re.search(r"ORDER BY \S+ LIMIT 1$", r["sql"]) and r["db"] in ("juice_sqlite", "ghost_mysql", "wp_mariadb")
        for q in v.get("query_vars", []):
            assert re.search(r"ORDER BY \S+ LIMIT 1$", q["sql"])


def test_v3_sources_pinned_and_referenced():
    import json
    d = json.load(open(os.path.join(ROOT, "range", "catalog", "gt", "v3_sources.json"), encoding="utf-8"))
    assert d["pins"]["minio-console"]["go_sum_h1"].startswith("h1:")
    assert all(len(d["pins"][k]["sha256"]) == 64 for k in ("prometheus", "traefik", "minio-console", "grafana"))
    g = d["apps"]["grafana"]                                 # route UI tu pkg/api/api.go (tag ghim cua image)
    assert d["pins"]["grafana"]["revision"] in d["pins"]["grafana"]["url"]
    assert {"/login", "/", "/explore"} <= {x["pattern"] for x in g}
    assert all(x["ref"].startswith("pkg/api/api.go:") for x in g) and any(x.get("conditional") for x in g)
    for app, items in d["apps"].items():
        assert items and all(x["pattern"].startswith("/") and "*" not in x["pattern"] and re.search(r":\d+|\(|\[", x["ref"])
                             for x in items), app


def test_instance_rules_g1_g3():
    assert v3.instance("/{slug}/{options}/", [{"name": "slug", "kind": "data"}, {"name": "options", "kind": "optional"}],
                       {"slug": "x"}) == ("/x/", None)
    assert v3.instance("/a/{t}", [{"name": "t", "kind": "enum", "alts": ["edit", "x"]}], {}) == ("/a/edit", None)
    assert v3.instance("/api/Products/{id}", [{"name": "id", "kind": "data"}], {}) == (None, "param_not_in_map:id")
    q = {"category_name": "uncategorized", "name": "hello-world", "year": "2026", "monthnum": "12"}
    w = v3.wp_rewrite_instance
    assert w("category/(.+?)/feed/(feed|rdf|rss|rss2|atom)/?$", "index.php?category_name=$matches[1]&feed=$matches[2]",
             q) == ("/category/uncategorized/feed/feed", None)
    assert w("([^/]+)(?:/([0-9]+))?/?$", "index.php?name=$matches[1]&page=$matches[2]", q) == ("/hello-world", None)
    assert w("([0-9]{4})/([0-9]{1,2})/([^/]+)(?:/([0-9]+))?/?$",
             "index.php?year=$matches[1]&monthnum=$matches[2]&name=$matches[3]&page=$matches[4]", q)[0] == "/2026/12/hello-world"
    assert w("page/?([0-9]{1,})/?$", "index.php?&paged=$matches[1]", q) == (None, "query_var_not_in_map:paged")
    assert w("^wp-sitemap\\.xml$", "index.php?sitemap=index", q) == ("/wp-sitemap.xml", None)


def test_express_preload_logs_end_on_early_close():
    """Oracle chi doc toi BODY_CAP roi dong: 'finish' co the khong phat -> end phai ghi ca o 'close' (mot lan)."""
    js = open(os.path.join(ROOT, "range", "gen", "v2", "gt", "runtime", "express_preload.js"), encoding="utf-8").read()
    assert "res.on('close'" in js and "res.on('finish'" in js and "__gtEnd" in js and "headersSent" in js
