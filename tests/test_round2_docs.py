"""VONG 2 (TASK 25): 25a khong tran so file JS + ngan sach rieng cho duong dan trich (extracted_verify); 25b chi muc REST
dang 'routes'; 25c spec OpenAPI/Swagger (json/yaml, chi GET, servers/basePath, example/default). Fixture TONG HOP (zz*)."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
import attack_worker as AW  # noqa: E402
from reconf.lib import library as L  # noqa: E402

K = "http://a.x.lab:80"


def _st():
    st = L.State("x.lab", None, ["10.9.0.0/24"])
    st.origins[K] = {"ip": "10.9.0.5", "live": True}
    st.live_origins = lambda: [K]
    return st


OAS3 = {"openapi": "3.0.1", "servers": [{"url": "/zz/{ver}", "variables": {"ver": {"default": "v9"}}}],
        "components": {"parameters": {"Tid": {"name": "tid", "in": "path", "schema": {"type": "string",
                                                                                        "default": "t-7"}}}},
        "paths": {"/items": {"get": {}},
                  "/items/{itemId}": {"get": {"parameters": [{"name": "itemId", "in": "path", "example": 42}]}},
                  "/things/{tid}/parts": {"parameters": [{"$ref": "#/components/parameters/Tid"}], "get": {}},
                  "/gadgets/{gid}": {"get": {}},
                  "/orders": {"post": {}}}}


def test_openapi3_get_only_servers_and_param_values():
    st = _st()
    got = [p for _, p in L.openapi_paths(st, K, "/static/zzspec.json", OAS3)]
    assert got == ["/zz/v9/items", "/zz/v9/items/42", "/zz/v9/things/t-7/parts", "/zz/v9/gadgets/1"]
    st.json_ids[(K, "/zz/v9/gadgets")] = "g5"                        # id da quan sat cua goc -> dung id do
    assert "/zz/v9/gadgets/g5" in [p for _, p in L.openapi_paths(st, K, "/static/zzspec.json", OAS3)]


def test_swagger2_basepath_and_out_of_scope_server():
    st = _st()
    sw = {"swagger": "2.0", "basePath": "/zzb/", "paths": {"/a": {"get": {}}, "/b/{n}": {"get": {"parameters": [
        {"name": "n", "in": "path", "default": "d1"}]}}}}
    assert [p for _, p in L.openapi_paths(st, K, "/swagger.json", sw)] == ["/zzb/a", "/zzb/b/d1"]
    other = dict(OAS3, servers=[{"url": "https://elsewhere.example.org/zz"}])
    assert L.openapi_paths(st, K, "/s.json", other) == []               # ngoai ROE -> khong sinh
    same = dict(OAS3, servers=[{"url": "http://b.x.lab:8080/zzc"}])
    assert {k for k, _ in L.openapi_paths(st, K, "/s.json", same)} == {"http://b.x.lab:8080"}
    nos = {"openapi": "3.0.0", "paths": {"/r": {"get": {}}}}
    assert [p for _, p in L.openapi_paths(st, K, "/s.json", nos)] == ["/r"]
    assert L.openapi_paths(st, K, "/s.json", {"paths": {"/r": {"get": {}}}}) == []   # khong phai spec


def test_yaml_spec_parsed_by_suffix_or_content_type():
    yml = "openapi: 3.0.0\nservers:\n  - url: /zy\npaths:\n  /p:\n    get: {}\n  /q:\n    put: {}\n"
    assert L.parse_doc("/zz.yaml", {"body_head": yml})["paths"]
    assert L.parse_doc("/zz", {"body_head": yml, "headers": {"content-type": "application/yaml"}})
    assert L.parse_doc("/zz", {"body_head": yml}) is None              # khong dau hieu yaml -> khong doc
    assert L.parse_doc("/zz.yaml", {"body_head": "a: [unclosed"}) is None
    st = _st()
    L.expand_doc(st, K, "/zz.yaml", {"status": 200, "body_head": yml})
    assert st.xcands[K] == {"/zy/p"}


IDX = {"namespaces": ["zz/v1"], "routes": {
    "/": {"methods": ["GET"]}, "/zz/v1": {"methods": ["GET"]}, "/zz/v1/items": {"methods": ["GET", "POST"]},
    "/zz/v1/items/(?P<id>[\\d]+)": {"methods": ["GET", "POST", "DELETE"]},
    "/zz/v1/items/(?P<parent>[\\d]+)/revs/(?P<id>[\\d]+)": {"methods": ["GET"]},
    "/zz/v1/only-post": {"methods": ["POST"]},
    "/zz/v1/rx/(?P<s>[^/]+)/(?:a|b)": {"methods": ["GET"]},
    "/zz/v1/th/(?P<sheet>[^\\/:<>\\*\\?\"\\|]+(?:\\/[^\\/:<>\\*\\?\"\\|]+)?)": {"methods": ["GET"]}}}


def test_rest_index_routes_one_instance_get_only():
    st = _st()
    got = sorted(p for _, p in L.rest_index_paths(st, K, "/zzapi/", IDX))
    assert got == ["/zzapi/", "/zzapi/zz/v1", "/zzapi/zz/v1/items", "/zzapi/zz/v1/items/1",
                   "/zzapi/zz/v1/items/1/revs/1", "/zzapi/zz/v1/th/1"]
    st.json_ids[(K, "/zzapi/zz/v1/items")] = "17"
    assert "/zzapi/zz/v1/items/17" in {p for _, p in L.rest_index_paths(st, K, "/zzapi/", IDX)}
    q = sorted(p for _, p in L.rest_index_paths(st, K, "/?zr=/", IDX))      # goc dang tham so truy van
    assert "/?zr=/zz/v1/items" in q and "/?zr=/zz/v1/items/1" in q
    assert L.rest_index_paths(st, K, "/x", {"routes": {"/a": {"methods": ["GET"]}}}) == []   # thieu namespaces


def test_api_doc_links_header_and_html_then_truncated_refetch():
    st = _st()
    resp = {"status": 200, "headers": {"link": '<http://a.x.lab/zzapi/>; rel="https://api.w.org/", '
                                               '</zzdesc.json>; rel="service-desc", </n>; rel="next"'},
            "body_head": '<html><link rel="service-desc" href="/zzd2.yaml"><link rel="stylesheet" href="/s.css">'}
    L.expand_doc(st, K, "/", resp)
    assert st.xdocs[K] == {"/zzapi/", "/zzdesc.json", "/zzd2.yaml"}
    st2 = _st()
    L.expand_doc(st2, K, "/big", {"status": 200, "body_head": '{"routes": {', "truncated": True})
    assert st2.xdocs[K] == {"/big"}                                     # bi cat -> tai lai DOC_CAP


def test_extracted_verify_budget_separate_from_crawl():
    st = _st()
    st.js[K] = {f"/js/{i}.js" for i in range(784)}                      # 25a: khong tran so file JS
    p = L.params(st, "js_link_extract", K)
    assert len(p["files"]) == 784 and L.c_max(p) == (784 + L.short_cost("js_link_extract")) * L.RETRY_MULT
    pl = L.plan(st, "js_link_extract", K, p, {})
    pl.apply([{"path": "/js/0.js", "resp": {"status": 200}, "paths": ["/zz/a", "/zz/b", "/zzconf/c.json"],
               "params": [("/zz/items", "")], "js": [f"/js/c{i}.js" for i in range(300)]}])
    assert not st.cands.get(K)                                          # khong tranh tran trang cua crawl
    assert st.xcands[K] == {"/zz/a", "/zz/b", "/zz/items/1"} and st.xdocs[K] == {"/zzconf/c.json"}
    assert len(st.js[K]) == 783 + 300                                   # chunk moi: khong tran
    assert L.targets(st, "extracted_verify") == [K]
    p = L.params(st, "extracted_verify", K)
    assert p["docs"] == ["/zzconf/c.json"] and p["paths"] == ["/zz/a", "/zz/b", "/zz/items/1"]
    assert L.c_max(p) == (4 + L.short_cost("extracted_verify")) * L.RETRY_MULT + L.step_cost("extracted_verify")
    pl = L.plan(st, "extracted_verify", K, p, {})
    assert pl.spec["kind"] == "http" and pl.spec["cap"] == (4 + L.SHORT_COST) * L.RETRY_MULT and pl.spec["short_max"] == L.SHORT_MAX
    assert pl.spec["requests"][0]["head"] == L.DOC_CAP and "head" not in pl.spec["requests"][1]
    spec = json.dumps(OAS3)
    pl.apply([{"rid": "doc:/zzconf/c.json", "path": "/zzconf/c.json", "resp": {"status": 200, "body_head": spec}},
              {"rid": "/zz/a", "path": "/zz/a", "resp": {"status": 200, "body_head": json.dumps([{"id": 5}])}}])
    assert L.targets(st, "extracted_verify") == [K]                     # spec -> duong dan moi
    p2 = L.params(st, "extracted_verify", K)
    assert p2["docs"] == [] and "/zz/v9/items/42" in p2["paths"] and "/zz/b" not in p2["paths"]
    L.mark_done(st, "extracted_verify", K)                              # Gateway tu choi -> khong de xuat lai
    assert L.targets(st, "extracted_verify") == []


def test_extracted_verify_stops_when_nothing_new():
    st = _st()
    st.xcands[K] = {"/zz/q"}
    pl = L.plan(st, "extracted_verify", K, L.params(st, "extracted_verify", K), {})
    pl.apply([])                                                       # het ngan sach truoc khi gui: van khong lap
    assert L.targets(st, "extracted_verify") == []


def test_worker_http_head_per_request(monkeypatch):
    heads = []
    monkeypatch.setattr(AW, "fetch", lambda *a, **k: heads.append(k.get("head")) or {"status": 200, "body_head": ""})
    AW.do_http({"requests": [{"scheme": "http", "connect": "10.0.0.1", "port": 80, "path": "/a", "head": 99},
                             {"scheme": "http", "connect": "10.0.0.1", "port": 80, "path": "/b"}]}, AW.Meter(5))
    assert heads == [99, AW.BODY_CAP]


def test_library_hash_covers_round2_docs():
    cfg = L.library_config()
    assert "extracted_verify" in cfg["order"] and cfg["num"]["extracted_verify"] == 28
    assert cfg["js_v2"]["js_cap_rule"] == "all_referenced" and cfg["js_max"] is None
