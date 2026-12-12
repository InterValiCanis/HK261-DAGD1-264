import pytest
"""Action vong 1 (chi code + test; KHONG chay do tran): crawl_deep_large, dirlist_expand, trich duong dan JSON/JS.
Tat dinh qua 10 PYTHONHASHSEED; chi phi <= c_max tren fixture; khong wordlist moi; khong Spring trong cd_tech_specific."""
import json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts"), HERE]
import attack_worker as W  # noqa: E402
import _round1_fixture as F  # noqa: E402
from reconf import classify as C  # noqa: E402
from reconf.lib import library as L, resources as RS  # noqa: E402


def test_spec_order_dag_and_config():
    assert L.NUM["crawl_deep_large"] == 25 and L.NUM["dirlist_expand"] == 26
    o = L.ORDER
    assert o.index("crawl_deep") < o.index("crawl_deep_large") < o.index("cd_generic")
    assert o.index("cd_tech_specific") < o.index("dirlist_expand") < o.index("nuclei_tech")
    assert [a for a in o if a not in ("crawl_deep_large", "dirlist_expand", "ip_sweep", "extracted_verify")] == L.ROUND0_ORDER
    assert L.CRAWL["crawl_deep_large"] == (5, 500) and L.JS_MAX is None and L.JS_CAP_RULE == "all_referenced"
    assert L.DIRLIST == {"max_dirs": 10, "max_entries": 200, "max_depth": 2, "max_subdirs": 10}
    cfg = L.library_config()
    assert cfg["js_max"] is None and cfg["js_v2"]["js_cap_rule"] == "all_referenced" and cfg["dirlist"] == L.DIRLIST and "crawl_deep_large" in cfg["order"]
    d = {n["id"]: n for n in L.dag()["nodes"]}
    assert {"crawl_deep_large", "dirlist_expand"} <= set(d)
    edges = L.dag()
    assert "listing_dir" in json.dumps(edges) and "dirlist_expand" in json.dumps(edges)


def test_no_new_wordlist_and_no_spring_in_tech_lists():
    assert set(RS.TECH_LIST) == {"wordpress", "php", "go", "node"}
    assert not any("spring" in k.lower() or "java" in k.lower() for k in RS.WORDLISTS)
    assert set(RS.WORDLISTS) == set(RS.wordlists_manifest()["lists"])           # khong wordlist moi ngoai manifest
    assert "java" not in L.PRODUCT_STACK.values() and "spring" not in json.dumps(L.PRODUCT_STACK).lower()


def test_c_max_new_actions():
    st, k = F.state_for(8080)
    assert L.c_max(L.params(st, "crawl_deep_large", k)) == (500 + L.short_cost("crawl_deep_large")) * L.RETRY_MULT + L.step_cost("crawl_deep_large")
    st.listings[k] = {"/a/": [f"/a/{i}" for i in range(300)], "/b/": ["/b/x"]}
    p = L.params(st, "dirlist_expand", k)
    assert [len(d["entries"]) for d in p["dirs"]] == [200, 1]                   # <= 200 muc / thu muc
    assert L.c_max(p) == (201 + 10 * 200 + L.short_cost("dirlist_expand")) * L.RETRY_MULT + L.step_cost("dirlist_expand")
    assert k in L.targets(st, "dirlist_expand")
    st2, k2 = F.state_for(8080)
    assert k2 not in L.targets(st2, "dirlist_expand")                           # chua co trang liet ke -> khong chay


def test_json_links_extraction():
    hal = '{"_links": {"self": {"href": "/api/a"}, "next": {"href": "/api/a?page=2"}}, "x": {"link": "/l"}}'
    assert W.json_links(hal) == ["/api/a", "/api/a?page=2", "/l"]
    wp = '{"namespaces": ["wp/v2"], "routes": {"/": {}, "/wp/v2/posts": {"_links": {"self": "http://h/wp-json/"}}}}'
    assert W.json_links(wp) == ["/", "/wp/v2/posts", "http://h/wp-json/"]
    assert W.json_links('{"routes": ["/a", "/b"], "links": [{"href": "/c"}, "/d"]}') == ["/a", "/b", "/c", "/d"]
    assert W.json_links('{"href": "/trunc", "url": "/u", "data": [1, 2') == ["/trunc", "/u"]    # than bi cat
    assert W.json_links("<html>{}</html>") == [] and W.json_links('{"href": "mailto:x"}') == []


def test_worker_listing_parser_identical_to_classifier():
    body = F.listing("/files/", ["a.txt", "d/", "../", "http://x/y", "sub/deep/", "b.txt"])
    for path in ("/files/", "/files"):
        assert W.listing_entries(body, path) == C.listing_entries(body, path)
    assert W.LISTING_MARKERS == C.LISTING_MARKERS
    r = {"status": 200, "body_head": body}
    assert W.is_listing(r) == C.is_listing(r) is True


@pytest.mark.slow
def test_fixture_cost_within_cmax_and_limits():
    r = F.run_all()
    c, d = r["crawl"], r["dirlist"]
    assert c["sent"] <= c["cmax"] == (500 + L.short_cost("crawl_deep_large")) * L.RETRY_MULT + L.step_cost("crawl_deep_large") and c["n"] == 500 and c["max_depth"] <= 5
    for pth in ("/api/users", "/api/items/1", "/wp/v2/posts", "/wp/v2/pages"):      # duong dan tu than JSON
        assert pth in c["paths"]
    assert not any("other.example.lab" in x for x in c["paths"])                     # khac origin: khong theo
    # crawl_deep_large da di qua /files/ va cac thu muc con (trang liet ke) -> moi thu muc da biet <= 200 muc, <= 10 thu muc
    assert d["sent"] <= d["cmax"] and d["dir_entries"][0] == 200 and max(d["dir_entries"]) <= 200
    assert len(d["dir_entries"]) <= 10
    assert d["levels"] == [1, 2] and len(d["subdirs"]) <= 10
    assert any(f.startswith("endpoint|http://site.example.lab:P") and "/files/f000.txt" in f for f in r["facts"])


def test_dirlist_recursion_limit_two_levels():
    """Chi biet /files/: cap 1 = muc cua /files/ (gom 12 thu muc con), cap 2 = muc cua <= 10 thu muc con;
    thu muc chau 'sub/' duoc GET o cap 2 nhung KHONG mo tiep (cap 3)."""
    srv = F.serve()
    try:
        st, k = F.state_for(srv.server_address[1])
        L.record_http(st, "cd_generic", k, "/files/", {"status": 200, "body_head": F.page("/files/")[2]})
        p, pl, m, res = F.run_action(st, k, "dirlist_expand")
    finally:
        srv.shutdown()
    paths = [x["path"] for x in res["pages"]]
    assert m.sent <= L.c_max(p) and sorted({x["level"] for x in res["pages"]}) == [1, 2]
    assert len(res["subdirs"]) == 10                                                   # 12 thu muc con, toi da 10
    assert any(x.endswith("/sub/") for x in paths) and not any(x.endswith("deep.txt") for x in paths)
    assert any(f[0] == "endpoint" and f[1].endswith("/files/d00/a.txt") for f in st.facts)


@pytest.mark.slow
def test_two_crawl_actions_deterministic_over_10_hashseeds():
    outs = set()
    for seed in range(10):
        env = dict(os.environ, PYTHONHASHSEED=str(seed))
        r = subprocess.run([sys.executable, os.path.join(HERE, "_round1_fixture.py")], env=env, capture_output=True,
                           text=True, timeout=300)
        assert r.returncode == 0, r.stderr
        outs.add(r.stdout.strip())
    assert len(outs) == 1, outs
