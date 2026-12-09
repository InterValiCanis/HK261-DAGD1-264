"""P4: bien the vi tri, thu vien 24 action (c_max, tien dieu kien, worker <= cap), Gateway ngan sach, tinh tien to
cua fixed, allowlist nuclei, wordlist SecLists (khong giao manifest GT ngoai trung ngau nhien)."""
import glob, inspect, itertools, json, os, sys

import pytest
import yaml

from v2 import generate as g
from v2.gt import routes as R
from reconf.schema import Action
from reconf.gateway.gateway import Gateway, cost_bound, is_passive
from reconf.lib import library as L, resources as RS, runner as RN

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import attack_worker as W  # noqa: E402

TEMPLATES = ["t01", "t02", "t03", "t04"]
HAVE_WL = os.path.exists(os.path.join(RS.EXPORT, "wordlists.json")) and os.path.isdir(RS.WL_DIR)
need_wl = pytest.mark.skipif(not HAVE_WL, reason="chua build wordlist (python -m reconf.lib.resources)")


# ---------------------------------------------------------------- B. bien the theo vi tri
@pytest.mark.parametrize("tid", TEMPLATES)
def test_position_vectors_unique_across_seeds(tid):
    vecs = [g.position_vector(g.resolve(tid, s)) for s in range(1, 11)]
    assert len(set(vecs)) == len(vecs)


@pytest.mark.parametrize("tid", TEMPLATES)
@pytest.mark.parametrize("seed", range(1, 6))
def test_variants_ev7_dev_only(tid, seed):
    m = g.resolve(tid, seed)
    dev, slots = g.dev_set()
    assert g.ev7(m)
    apps = [h["app"] for h in m["hosts"]]
    assert set(apps) <= dev and len(apps) == len(set(apps))          # chi app DEV, khong trung app
    for h in m["hosts"]:
        if h["expose"] == "direct":
            assert not h["tls"] and not h["waf"]
        if h["tls_fixed"]:
            assert h["tls"] and h["expose"] == "proxy"
    if tid == "t04":
        assert len(g.summary(m)["front_ips"]) == 1


def test_variants_vary_each_dimension():
    seen = {"expose": set(), "slot_app": set(), "tls": set()}
    for tid, s in itertools.product(TEMPLATES, range(1, 6)):
        for h in g.resolve(tid, s)["hosts"]:
            seen["expose"].add(h["expose"])
            if h["slot"]:
                seen["slot_app"].add(h["app"])
            if not h["tls_fixed"]:
                seen["tls"].add(h["tls"])
    assert seen["expose"] == {"proxy", "direct"} and seen["tls"] == {True, False}
    assert seen["slot_app"] == {"grafana", "prometheus", "phpmyadmin", "adminer"}


# ---------------------------------------------------------------- C. worker khong bao gio vuot cap
def test_worker_http_never_exceeds_cap(monkeypatch):
    calls = []
    monkeypatch.setattr(W, "fetch", lambda *a, **k: calls.append(a) or {"status": 200, "body_head": ""})
    m = W.Meter(5)
    out = W.do_http({"requests": [{"scheme": "http", "connect": "10.0.0.1", "port": 80, "path": f"/{i}"}
                                  for i in range(20)]}, m)
    assert len(calls) == 5 == m.sent and len(out) == 5


def test_worker_crawl_depth_and_cap(monkeypatch):
    site = {"/": '<a href="/a"><a href="/b"><script src="/app.js"></script><a href="http://other.test/x">',
            "/a": '<a href="/a1"><a href="/a2">', "/b": '<a href="/b1">'}
    monkeypatch.setattr(W, "fetch", lambda s, c, p, path, h=None, **k: {"status": 200, "body_head": site.get(path, "")})
    o = {"scheme": "http", "host": "h.example.lab", "port": 80, "connect": "10.0.0.1"}
    r = W.do_crawl({"origin": o, "seeds": ["/"], "max_depth": 1}, W.Meter(20))
    assert [p["path"] for p in r["pages"]] == ["/", "/a", "/b"] and r["js"] == ["/app.js"]
    r = W.do_crawl({"origin": o, "seeds": ["/"], "max_depth": 3}, W.Meter(4))
    assert len(r["pages"]) == 4


def test_worker_dns_ports_cap(monkeypatch):
    monkeypatch.setattr(W, "dns_query", lambda s, n, q=1: {"name": n, "rcode": 3, "a": []})
    m = W.Meter(3)
    with pytest.raises(W.Cap):
        W.do_dns({"server": "x", "queries": [{"name": f"{i}.x"} for i in range(5)]}, m)
    assert m.sent == 3


# ---------------------------------------------------------------- C. 24 action: tien dieu kien + ke hoach <= c_max
def _rich_state():
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    st.add_name("shop.example.lab", "dns", ["10.10.0.20"])
    st.ips |= {"10.10.0.20", "10.10.0.53"}
    st.ports["10.10.0.20"] = {80: "open", 443: "open", 22: "closed"}
    k = "https://shop.example.lab:443"
    st.origins[k] = {"ip": "10.10.0.20", "live": True}
    st.origins["http://10.10.0.20:80"] = {"ip": "10.10.0.20", "live": True}
    st.js[k] = {f"/js/{i}.js" for i in range(40)}
    st.tech[k] = {"wordpress", "php"}
    return st


@need_wl
def test_all_24_actions_have_targets_and_plans_within_cmax():
    assert len(L.SPEC) == 24 and sorted(L.NUM.values()) == list(range(1, 25)) and set(L.ORDER) == set(L.NUM)
    st = _rich_state()
    env = {"passive": {"ct": {"fqdn": "ct.passive.lab", "ip": "10.10.200.10", "path": "/c"},
                       "pdns": {"fqdn": "pdns.passive.lab", "ip": "10.10.200.10", "path": "/p"}}}
    if not os.path.exists(os.path.join(RS.EXPORT, "nuclei_allowlist.json")):
        pytest.skip("chua build allowlist nuclei")
    for a in L.ORDER:
        ts = L.targets(st, a)
        assert ts, a
        p = L.params(st, a, ts[0])
        cm = L.c_max(p)
        assert cm == L.c_max(L.params(st, a, ts[0]))               # tat dinh
        pl = L.plan(st, a, ts[0], p, env)
        sp = pl.spec
        assert sp["cap"] == cm
        n = {"dns": lambda: len(sp["queries"]), "ports": lambda: len(sp["targets"]), "tls": lambda: len(sp["targets"]),
             "http": lambda: len(sp["requests"]), "passive": lambda: 1, "crawl": lambda: 0,
             "js": lambda: len(sp["files"])}.get(sp.get("kind"), lambda: 0)()
        assert n <= cm, (a, n, cm)


def test_preconditions_do_not_read_gt():
    src = inspect.getsource(L)
    assert "gt.json" not in src and "v2.gt" not in src and "resolved_manifest" not in src
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    # trang thai rong: chi action khong can fact moi co muc tieu
    assert {a for a in L.ORDER if L.targets(st, a)} == {"ct_log_query", "passive_dns", "dns_brute_small",
                                                         "dns_brute_large"}


def test_dag_export():
    d = L.dag()
    assert len(d["nodes"]) == 24 and all(n["precondition"] for n in d["nodes"])
    assert {"from": "http_probe", "to": "crawl_shallow", "via": "live_origin"} in d["edges"]
    assert L.dag_dot(d).startswith("digraph")


# ---------------------------------------------------------------- Gateway
@need_wl
def test_gateway_lib_cost_bound_recomputed_and_budget():
    st = _rich_state()
    p = L.params(st, "cd_generic", "https://shop.example.lab:443")
    a = Action(name="cd_generic", adapter="lib", target="shop.example.lab", params={**p, "c_max": 1})
    assert cost_bound(a)["requests"] == L.c_max(p) == p["n"] + 2       # khong tin truong khai bao
    gw = Gateway(["example.lab"], ["10.10.0.0/24"], budget={"requests": L.c_max(p) - 1},
                 passive_sources=["ct.passive.lab"])
    assert gw.authorize(a).reason == "budget_exceeded"
    ct = Action(name="ct_log_query", adapter="lib", target="ct.passive.lab", params={"action": "ct_log_query"})
    assert is_passive(ct) and gw.authorize(ct).allow
    assert gw.authorize(Action(name="ct_log_query", adapter="lib", target="example.lab",
                               params={"action": "ct_log_query"})).reason == "passive_off_source"
    assert not is_passive(Action(name="passive_dns", adapter="dnsx", target="example.lab"))   # action P1 giu nguyen


# ---------------------------------------------------------------- tinh tien to (lab gia lap tat dinh)
class FakeLab:
    """Phan hoi tat dinh tu manifest (khong docker). Chi phi thuc = so request trong ke hoach."""

    def __init__(self, m, tmp):
        self.m, self.build = m, str(tmp)
        self.passive = {s["kind"]: s for s in m["passive_sources"]}
        self.names = {r["name"]: r["ip"] for r in m["dns"]["records"]}
        self.open = {}
        for e in m["endpoints"]:
            ip = self.names.get(e["fqdn"], e["fqdn"])
            self.open.setdefault(ip, set()).add(e["port"])
        self._units = 0

    def mark(self):
        self._units = 0

    def measure(self, group, settle=0):
        return {"units": self._units}

    def worker(self, spec, tag):
        k = spec["kind"]
        res = None
        if k == "passive":
            res = {"status": 200, "body_head": json.dumps({"entries": [{"dns_names": [c["fqdn"]]}
                                                                       for c in self.m["tls"]["certs"]]})
                   if spec["host"].startswith("ct") else json.dumps(self.m.get("pdns", {}))}
            n = 1
        elif k == "dns":
            res = [{"name": q["name"], "rcode": 0, "a": [self.names[q["name"]]] if q["name"] in self.names else []}
                   for q in spec["queries"]][:spec["cap"]]
            n = len(res)
        elif k == "ports":
            res = [{"ip": ip, "port": p, "state": "open" if p in self.open.get(ip, ()) else "closed"}
                   for ip, p in spec["targets"]]
            n = len(res)
        elif k == "tls":
            res, n = [{"ip": t["ip"], "port": t["port"], "sans": [t["sni"]]} for t in spec["targets"]], 1
        elif k == "http":
            res = [{"rid": r["rid"], "path": r["path"], "host": r.get("host"),
                    "resp": {"status": 200 if r["path"] in ("/", "/robots.txt", "/admin") else 404,
                             "body_sha256": r["path"], "body_head": "",
                             "headers": {"server": "nginx", "x-powered-by": "PHP/8.3"}}}
                   for r in spec["requests"]]
            n = len(res)
        elif k == "crawl":
            res, n = {"pages": [{"path": "/", "depth": 0, "resp": {"status": 200, "body_sha256": "r"}}],
                      "js": ["/m.js"], "ext": []}, 1
        elif k == "js":
            res, n = [{"path": f, "resp": {"status": 200}, "paths": ["/api/x"]} for f in spec["files"]], len(spec["files"])
        self._units = n
        return {"result": res, "sent": n, "cap_hit": False}

    def nuclei(self, spec, state, tag):
        self._units = 3
        return {"result": [], "sent": None}


@need_wl
def test_fixed_prefix_property_and_fill(tmp_path, monkeypatch):
    monkeypatch.setattr(RS, "nuclei_allowlist", lambda: {"groups": {"tech": {"requests": 3}, "exposure": {"requests": 3}}})
    m = g.resolve("t01", 1)

    def fresh():
        return L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"])

    full, spent_full, stop = RN.run_policy(FakeLab(m, tmp_path), fresh(), m, 10 ** 9, "fixed")
    ex_full = [e for e in full if e["decision"] == "ok"]
    assert stop is None and len(ex_full) > 30
    assert {e["action"] for e in ex_full} == set(L.ORDER)
    for frac in (0.5, 0.2, 0.05):
        st = fresh()
        log, spent, stop = RN.run_policy(FakeLab(m, tmp_path), st, m, int(spent_full * frac), "fixed")
        ex = [e for e in log if e["decision"] == "ok"]
        assert stop == "budget_exceeded" and log[-1]["decision"] == "budget_exceeded"
        assert [(e["action"], e["target"]) for e in ex] == [(e["action"], e["target"]) for e in ex_full[:len(ex)]]
        pref = set()
        for e in ex_full[:len(ex)]:
            pref |= {tuple(x) for x in e["new_facts"]}
        assert set(st.facts) == pref
        assert spent <= int(spent_full * frac)
    # fixed_fill: bo qua action khong vua, di tiep; khong bao gio vuot B
    st = fresh()
    b = int(spent_full * 0.2)
    log, spent, stop = RN.run_policy(FakeLab(m, tmp_path), st, m, b, "fixed_fill")
    ex = [e for e in log if e["decision"] == "ok"]
    first_refusal = next(i for i, e in enumerate(log) if e["decision"] != "ok")
    assert stop is None and spent <= b and any(e["i"] > first_refusal for e in ex)


# ---------------------------------------------------------------- do thuc (xuat tu scripts/p4_run.py)
@pytest.mark.parametrize("pair", ["t01-s1", "t04-s1"])
def test_measured_cost_within_cmax_all_24(pair):
    p = os.path.join(ROOT, "exports", "p4", pair, "lib_result.json")
    if not os.path.exists(p):
        pytest.skip("chua chay p4_run.py lib")
    r = json.load(open(p, encoding="utf-8"))
    assert set(r["per_action"]) == set(L.ORDER), r["not_run"]
    for a, x in r["per_action"].items():
        assert x["violations"] == 0 and x["max_ratio"] <= 1.0, (a, x)


def test_prefix_export_t01_s1():
    p = os.path.join(ROOT, "exports", "p4", "t01-s1", "prefix.json")
    if not os.path.exists(p):
        pytest.skip("chua chay test tien to tren lab")
    for row in json.load(open(p, encoding="utf-8")):
        assert row["sequence_is_prefix"] and row["facts_equal"], row


# ---------------------------------------------------------------- nuclei allowlist + wordlist
def test_nuclei_allowlist_no_forbidden_tags():
    p = os.path.join(RS.EXPORT, "nuclei_allowlist.json")
    if not os.path.exists(p):
        pytest.skip("chua build allowlist")
    a = json.load(open(p, encoding="utf-8"))
    assert a["tag"] == RS.NUCLEI_TEMPLATES_TAG and a["commit"] == RS.NUCLEI_TEMPLATES_COMMIT
    for gname, grp in a["groups"].items():
        assert grp["requests"] == sum(t["requests"] for t in grp["items"]) > 0
        for t in grp["items"]:
            assert not set(t["tags"]) & RS.FORBIDDEN_TAGS and set(t["tags"]) & {"tech", "exposure"}, t
    files = glob.glob(os.path.join(RS.NUCLEI_ALLOW_DIR, "*", "*.yaml"))
    for f in files:                                    # kiem lai tren chinh file duoc mount vao nuclei
        doc = yaml.safe_load(open(f, encoding="utf-8"))
        tags = RS._tags(doc["info"])
        assert not tags & RS.FORBIDDEN_TAGS and str(doc["info"]["severity"]).lower() == "info"
        assert RS.template_requests(doc)


@need_wl
def test_wordlists_are_seclists_cuts_and_overlap_with_gt_manifest_is_reported():
    man = RS.wordlists_manifest()
    assert man["commit"] == RS.SECLISTS_COMMIT
    for wid in RS.WORDLISTS:
        lines = RS.load_wordlist(wid)                # sha256 khop manifest
        if os.path.isdir(RS.SECLISTS):
            assert RS.cut(wid)[1] == lines           # dung N dong hop le dau tien cua file SecLists ghim
    gt_paths = set()
    for f in glob.glob(os.path.join(R.GT_DIR, "*.yaml")):
        if f.endswith("exposure_rules.yaml"):
            continue
        for r in yaml.safe_load(open(f, encoding="utf-8"))["routes"]:
            gt_paths.add(R.normalize_route(R._instantiate(r["path"], r.get("sample"))))
    overlap = {}
    for wid, (_, _, kind) in RS.WORDLISTS.items():
        if kind != "path":
            continue
        wl = {R.normalize_route(x) for x in RS.load_wordlist(wid)}
        overlap[wid] = sorted(wl & gt_paths)
    total_wl = sum(len(RS.load_wordlist(w)) for w in overlap)
    rep = {"gt_manifest_paths": len(gt_paths), "wordlist_entries": total_wl,
           "overlap_counts": {k: len(v) for k, v in overlap.items()}, "overlap": overlap}
    with open(os.path.join(RS.EXPORT, "wordlist_overlap.json"), "w", encoding="utf-8") as fh:
        json.dump(rep, fh, indent=1)
    print("\nwordlist x GT manifest overlap:", rep["overlap_counts"])
    # trung ngau nhien: moi muc trung DEU nam trong cat SecLists (da kiem o tren), va la thieu so nho
    assert sum(rep["overlap_counts"].values()) < 0.05 * total_wl


def test_vhost_sig_ignores_echoed_host_and_dynamic_ids():
    """Hoi quy t01-s2: MinIO API (307 lap lai Host trong Location + than) khong duoc sinh 99 vhost gia."""
    from reconf.lib import library as L
    mk = lambda h: {"status": 307, "location": f"http://{h}:9001",  # noqa: E731
                    "body_head": f'<a href="http://{h}:9001">Temporary Redirect</a>.'}
    assert L.vhost_sig(mk("nx-a1.example.lab"), "nx-a1.example.lab") == L.vhost_sig(mk("mail.example.lab"), "mail.example.lab")
    x = {"status": 404, "body_head": "<RequestId>187F2A3B4C5D6E7F</RequestId><Host>nx-a1.example.lab</Host>"}
    y = {"status": 404, "body_head": "<RequestId>187F2A3B4C5D9999</RequestId><Host>shop.example.lab</Host>"}
    assert L.vhost_sig(x, "nx-a1.example.lab") == L.vhost_sig(y, "shop.example.lab")
    # hoi quy t02-s1/t01-s1: nhan dau la chuoi con cua than (trang nginx mac dinh, Grafana '/login') khong tao vhost gia
    page = {"status": 200, "body_head": "<title>Welcome to nginx!</title> web server ... support ... <a href=\"/login\">"}
    for nm in ("m.example.lab", "web.example.lab", "support.example.lab", "login.example.lab", "css.example.lab"):
        assert L.vhost_sig(page, nm) == L.vhost_sig(page, "nx-a1.example.lab"), nm
    assert L.vhost_sig({"status": 200, "body_head": "<title>Shop</title>"}, "shop.example.lab") != \
        L.vhost_sig({"status": 404, "body_head": "404 page not found"}, "nx-a1.example.lab")
