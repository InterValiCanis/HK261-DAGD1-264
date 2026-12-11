"""VONG 2 (TASK 22): trich JS chung (template, tien to + doan, tuong doi, chunk, tham so) - fixture TONG HOP, offline."""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
import attack_worker as AW  # noqa: E402
from reconf.lib import library as L  # noqa: E402

# ten/duong dan trong fixture la tu bia (zz*), khong trung ung dung nao trong range
FIX = r'''
const zzPrefix = "/zz-gw/v9";
var homeUrl = '/zzhome';
fetch(zzPrefix + "/widgets");
fetch(`${zzPrefix}/gadgets?x=1`);
fetch(`${zzPrefix}/${id}/parts`);
get(zzPrefix + "/" + itemId);
load("zzconf/settings.json"); load('./zzspec.yaml');
import("./chunk-zz1.js"); import('../shared/zz2.mjs');
const t = `/zztpl/${a}`;
'''


def test_js_extract_synthetic():
    ex = AW.js_extract(FIX, "/static/js/main.js")
    p = set(ex["paths"])
    assert {"/zz-gw/v9/widgets", "/zz-gw/v9/gadgets"} <= p                  # tien to + doan (+ va template)
    assert "/zztpl/" in p or "/zztpl" in p                                  # template literal
    assert {"/zzconf/settings.json", "/zzspec.yaml"} <= p                   # tai lieu tuong doi
    assert ("/zz-gw/v9", "/parts") in ex["params"] and ("/zz-gw/v9", "") in ex["params"]
    assert ex["js"] == ["/static/js/chunk-zz1.js", "/static/shared/zz2.mjs"]


def test_js_extract_base_needs_name_and_nearest_assignment():
    body = 'var colour = "/nope"; f(colour + "/x"); var apiBase="/a1"; f(apiBase+"/k"); apiBase="/a2"; f(apiBase+"/k")'
    p = set(AW.js_extract(body)["paths"])
    assert "/nope/x" not in p                                               # ten bien khong mang nghia tien to
    assert {"/a1/k", "/a2/k"} <= p                                          # gan GAN NHAT truoc vi tri dung


def test_js_extract_deterministic_and_bounded():
    body = 'var apiRoot="/r";' + "".join(f'f(apiRoot+"/p{i}");' for i in range(500))
    a, b = AW.js_extract(body), AW.js_extract(body)
    assert a == b
    assert len([x for x in a["paths"] if x.startswith("/r/")]) == AW.JS_COMBO_MAX
    assert AW.js_extract(None) == {"paths": [], "params": [], "js": []}


def test_library_constants_match_worker():
    assert (L.JS_COMBO_MAX, L.JS_PARAM_MAX) == (AW.JS_COMBO_MAX, AW.JS_PARAM_MAX)
    assert L.library_config()["js_v2"]["extract_sha256"] == L._js_extract_sha256()


def test_param_instance_uses_observed_json_id():
    st = L.State("x.lab", None, [])
    k = "http://a.x.lab:80"
    assert L.param_instance(st, k, "/zz/items", "/parts") == "/zz/items/1/parts"
    L.note_json_id(st, k, "/zz/items/?q=1", {"status": 200, "body_head": json.dumps([{"id": 42}, {"id": 7}])})
    L.note_json_id(st, k, "/zz/items", {"status": 200, "body_head": json.dumps([{"id": 9}])})   # id dau tien giu
    assert L.param_instance(st, k, "/zz/items", "") == "/zz/items/42"
    L.note_json_id(st, k, "/zz/d", {"status": 200, "body_head": json.dumps({"data": [{"id": "u1"}]})})
    assert st.json_ids[(k, "/zz/d")] == "u1"
    L.note_json_id(st, k, "/zz/e", {"status": 404, "body_head": "[{\"id\": 1}]"})
    assert (k, "/zz/e") not in st.json_ids


def test_nuclei_rl_change_changes_library_hash(monkeypatch):
    h0 = json.dumps(L.library_config(), sort_keys=True)
    monkeypatch.setitem(L.NUCLEI_FIXED, "pc", 2)
    h1 = json.dumps(L.library_config(), sort_keys=True)
    monkeypatch.undo()
    monkeypatch.setattr(L, "nuclei_rl", lambda rate=None: 18)
    h2 = json.dumps(L.library_config(), sort_keys=True)
    assert len({h0, h1, h2}) == 3


def _round2_block(src, start, end):
    i = src.index(start)
    return src[i:src.index(end, i)]


def test_no_app_route_literals_in_round2_code():
    """Ma vong 2 KHONG chua chuoi duong dan cua ung dung (vd '/api/', '/rest/') - chi regex chung."""
    src = open(os.path.join(ROOT, "scripts", "attack_worker.py"), encoding="utf-8").read()
    blk = _round2_block(src, "_JS_PATH =", "def do_js")
    lib = open(os.path.join(ROOT, "src", "reconf", "lib", "library.py"), encoding="utf-8").read()
    blk += _round2_block(lib, "def note_json_id", "def record_http")
    lits = re.findall(r'''["']([^"'\\]*)["']''', blk)
    bad = [s for s in lits if re.fullmatch(r"/[A-Za-z][\w\-]*(/[\w\-]+)*/?", s)]
    assert not bad, bad


def test_js_chunks_get_second_pass_then_stop():
    st = L.State("x.lab", None, [])
    k = "http://a.x.lab:80"
    st.js[k] = {"/m.js"}
    st.live_origins = lambda: [k]
    assert L.targets(st, "js_link_extract") == [k]
    pl = L.plan(st, "js_link_extract", k, L.params(st, "js_link_extract", k), {})
    assert pl is not None
    pl.apply([{"path": "/m.js", "resp": {"status": 200}, "paths": [], "params": [], "js": ["/c1.js"]}])
    st.done.add(("js_link_extract", k))                     # runner: sau apply
    assert L.targets(st, "js_link_extract") == [k]          # chunk moi -> them 1 luot
    pl.apply([{"path": "/c1.js", "resp": {"status": 200}, "paths": [], "params": [], "js": ["/m.js"]}])
    assert L.targets(st, "js_link_extract") == []           # khong co chunk moi -> dung
    st.js[k] = {"/c2.js"}; st.js_pending.add(k)
    L.mark_done(st, "js_link_extract", k)                   # bi tu choi -> khong de xuat lai
    assert L.targets(st, "js_link_extract") == []
