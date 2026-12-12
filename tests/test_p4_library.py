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
    out = W.do_dns({"server": "x", "queries": [{"name": f"{i}.x"} for i in range(5)]}, m)   # cham tran: tra tung phan
    assert m.sent == 3 and len(out) == 3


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
    st.listings[k] = {"/uploads/": [f"/uploads/{i}.txt" for i in range(5)]}      # vong 1: dirlist_expand
    st.xcands[k] = {f"/x/{i}" for i in range(7)}                                  # vong 2: extracted_verify
    st.xdocs[k] = {"/spec.json"}
    return st


@need_wl
def test_all_24_actions_have_targets_and_plans_within_cmax():
    assert len(L.SPEC) == 28 and sorted(L.NUM.values()) == list(range(1, 29)) and set(L.ORDER) == set(L.NUM)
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
        assert sp["cap"] == cm - L.step_cost(a)   # lo chinh; buoc tien to rieng
        n = {"dns": lambda: len(sp["queries"]), "ports": lambda: len(sp["targets"]), "tls": lambda: len(sp["targets"]),
             "http": lambda: len(sp["requests"]), "passive": lambda: 1, "crawl": lambda: 0,
             "js": lambda: len(sp["files"]),
             "dirlist": lambda: sum(len(d["entries"]) for d in sp["dirs"])}.get(sp.get("kind"), lambda: 0)()
        assert n <= cm, (a, n, cm)


def test_preconditions_do_not_read_gt():
    src = inspect.getsource(L)
    assert "gt.json" not in src and "v2.gt" not in src and "resolved_manifest" not in src
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    # trang thai rong: chi action khong can fact moi co muc tieu
    assert {a for a in L.ORDER if L.targets(st, a)} == {"ct_log_query", "passive_dns", "dns_brute_small",
                                                         "dns_brute_large", "ip_sweep"}   # ip_sweep: dai trong ROE


def test_dag_export():
    d = L.dag()
    assert len(d["nodes"]) == 28 and all(n["precondition"] for n in d["nodes"])
    assert {"from": "http_probe", "to": "crawl_shallow", "via": "live_origin"} in d["edges"]
    assert L.dag_dot(d).startswith("digraph")


# ---------------------------------------------------------------- Gateway
@need_wl
def test_gateway_lib_cost_bound_recomputed_and_budget():
    st = _rich_state()
    p = L.params(st, "cd_generic", "https://shop.example.lab:443")
    a = Action(name="cd_generic", adapter="lib", target="shop.example.lab", params={**p, "c_max": 1})
    assert cost_bound(a)["requests"] == L.c_max(p) == (p["n"] + L.CALIB + L.short_cost("cd_generic")) * L.RETRY_MULT + L.step_cost("cd_generic")   # khong tin truong khai bao (3 nx)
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
        elif k == "sweep":                                    # = attack_worker.do_sweep: host vang -> 1 lan thu
            res = []
            for ip in spec["ips"]:
                for i, p in enumerate(spec["ports"]):
                    if ip not in self.open:
                        res.append({"ip": ip, "port": p, "state": "filtered"})
                        break
                    res.append({"ip": ip, "port": p, "state": "open" if p in self.open[ip] else "closed"})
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
    # dirlist_expand chi chay khi co trang liet ke (FakeLab khong tra trang liet ke nao)
    assert {e["action"] for e in ex_full} == set(L.ORDER) - {"dirlist_expand"}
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
    order = r.get("order") or L.ROUND0_ORDER                 # run vong 0 khong ghi order (24 action)
    assert set(r["per_action"]) | set(r["not_run"]) == set(order) and not r["not_run"], r["not_run"]
    for a, x in r["per_action"].items():
        assert x["violations"] == 0 and x["max_ratio"] <= 1.0, (a, x)


def test_prefix_export_t01_s1():
    """Test tien to CO DIEU KIEN tren lab (dinh nghia P4 muc 2, scripts/p4_run.py:prefix_verdict).
    DAT khi: chuoi action/request cua run nho trung tien to cua run B_max cho toi quan sat khac nhau dau tien, VA quan
    sat do (cung request) co bang chung phia muc tieu (short = than ngan hon Content-Length, hash than, status, DNS,
    cong, cert); neu KHONG co quan sat nao khac thi fact phai bang nhau tuyet doi. Moi khac biet khong co bang chung
    phia muc tieu -> TRUOT. Ly do can dieu kien: Juice v20.5.0 khai Content-Length thua o trang liet ke /ftp
    (range/catalog.yaml apps.juice-shop.known_behavior) -> proxy cat duoi phan hoi khong tat dinh.
    Phan tat dinh cua code van kiem tuyet doi o tests/test_determinism.py."""
    p = os.path.join(ROOT, "exports", "p4", "t01-s1", "prefix.json")
    if not os.path.exists(p):
        pytest.skip("chua chay test tien to tren lab")
    for row in json.load(open(p, encoding="utf-8")):
        v = row.get("verdict")
        assert v is not None, "prefix.json cu (chua co verdict) - can chay lai voi dinh nghia moi"
        assert row["sequence_is_prefix"] and v["ok"], v
        if v["mode"] == "exact":
            assert row["facts_equal"], row
        else:
            assert v["mode"] == "target_divergence" and v["evidence"] and v["request"], v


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
def test_wordlists_are_seclists_cuts_and_overlap_with_gt_manifest_is_reported(tmp_path):
    man = RS.wordlists_manifest()
    assert man["commit"] == RS.SECLISTS_COMMIT
    for wid in RS.WORDLISTS:
        lines = RS.load_wordlist(wid)                # sha256 khop manifest
        if os.path.isdir(RS.SECLISTS):
            assert RS.cut(wid)[1] == lines           # dung N dong hop le dau tien cua file SecLists ghim
    gt_paths = set()
    for f in glob.glob(os.path.join(R.GT_DIR, "*.yaml")):
        if f.endswith(("exposure_rules.yaml", "unreachable_taxonomy.yaml", "fp_adjudication.yaml", "v3_params.yaml",
                       "v3_header_defaults.yaml")):
            continue
        doc = yaml.safe_load(open(f, encoding="utf-8"))
        if f.endswith("privileged_php.yaml"):            # nguon dac quyen: diem vao PHP nhom (a)
            for rec in doc["apps"].values():
                gt_paths.update(R.normalize_route(e["path"]) for e in rec["entries"])
            continue
        for r in doc["routes"]:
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
    # test KHONG ghi de file duoc git theo doi; ghi bao cao that: WRITE_REPORTS=1 pytest ... (-> exports/p4/)
    out = os.path.join(RS.EXPORT if os.environ.get("WRITE_REPORTS") == "1" else str(tmp_path), "wordlist_overlap.json")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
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


# ---------------------------------------------------------------- muc 4: loc wildcard, cong suc khoe
def test_worker_and_library_vhost_sig_identical():
    assert W._DYN.pattern == L._DYN.pattern
    cases = [({"status": 200, "body_head": "nonce=QWxhZGRpbjpvcGVuIHNlc2FtZQ== token 1234 x.example.lab"}, "x.example.lab"),
             ({"status": 302, "location": "http://a.example.lab/login?id=5"}, "a.example.lab"), ({}, "z")]
    for resp, nm in cases:
        assert W.vsig(resp, nm) == L.vhost_sig(resp, nm)


def test_adminer_random_nonce_and_csrf_do_not_create_vhosts():
    import base64
    page = lambda: {"status": 200, "body_head": (  # noqa: E731
        f'<meta nonce="{base64.b64encode(os.urandom(16)).decode()}"><input name="token" '
        f'value="{os.urandom(20).hex()}:{os.urandom(8).hex()}">Adminer 4.8.1')}
    assert len({L.vhost_sig(page(), f"w{i}.example.lab") for i in range(20)}) == 1


def _dns_plan(monkeypatch, extra=()):
    monkeypatch.setattr(RS, "load_wordlist", lambda name: ["www", "shop"])
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    a = "dns_brute_small"
    p = L.params(st, a, st.domain)
    p["extra_names"] = list(extra)
    return st, a, p, L.plan(st, a, st.domain, p, {"passive": {}})


def test_dns_brute_wildcard_filter_puredns_style(monkeypatch):
    """*.example.lab -> 10.10.0.80 (proxy). 'stale' (pDNS cu) cung IP + cung trang mac dinh -> KHONG thanh host;
    'shop' la vhost that tren proxy (khac trang mac dinh) -> host; 'www' IP rieng -> host."""
    st, a, pl_p, pl = _dns_plan(monkeypatch, extra=["stale.example.lab"])
    wilds = pl.spec["wildcard_http"]["randoms"]
    assert len(wilds) == L.WILD_LABELS and all(w in [q["name"] for q in pl.spec["queries"]] for w in wilds)
    ans = {"www.example.lab": ["10.10.0.20"]}
    monkeypatch.setattr(W, "dns_query", lambda s, n, q=1: {"name": n, "rcode": 0, "a": ans.get(n, ["10.10.0.80"])})
    pages = {"shop.example.lab": {"status": 200, "body_head": "<title>Shop</title>"}}
    monkeypatch.setattr(W, "fetch", lambda sc, ip, port, path, host, **kw: pages.get(
        host, {"status": 404, "body_head": f"404 page not found {os.urandom(8).hex()}"}))
    m = W.Meter(pl.spec["cap"])
    out = W.do_dns(pl.spec, m)
    assert m.sent <= L.c_max(pl_p)                                  # chi phi kiem wildcard nam trong c_max
    by = {r["name"]: r for r in out}
    assert by["stale.example.lab"]["wc_http"] == "same" and by["shop.example.lab"]["wc_http"] == "diff"
    assert "wc_http" not in by["www.example.lab"]
    pl.apply(out)
    hosts = set(st.hosts()) if hasattr(st, "hosts") else {n for n, v in st.names.items() if v["ips"] and not v["wildcard"]}
    assert {"www.example.lab", "shop.example.lab"} <= hosts and "stale.example.lab" not in hosts
    assert not any(w in hosts for w in wilds)
    assert ("domain_dns", "stale.example.lab") not in {tuple(k[:2]) for k in st.facts}


def test_dns_brute_wildcard_undecidable_keeps_name(monkeypatch):
    st, a, pl_p, pl = _dns_plan(monkeypatch)
    monkeypatch.setattr(W, "dns_query", lambda s, n, q=1: {"name": n, "rcode": 0, "a": ["10.10.0.80"]})
    monkeypatch.setattr(W, "fetch", lambda *x, **k: {"status": None})   # khong co web mac dinh -> khong ket luan
    out = W.do_dns(pl.spec, W.Meter(pl.spec["cap"]))
    assert {r.get("wc_http") for r in out if r["name"] == "www.example.lab"} == {"undecidable"}
    pl.apply(out)
    assert st.names["www.example.lab"]["wildcard"] is False


def test_vhost_enum_unstable_calibration_concludes_nothing():
    st = _rich_state()
    t = "10.10.0.20:80"
    pl = L.plan(st, "vhost_enum", t, L.params(st, "vhost_enum", t), {"passive": {}})
    res = [{"rid": r["rid"], "resp": {"status": 200, "body_head": f"page {k}-{'x' * k}"}}
           for k, r in enumerate(pl.spec["requests"])]
    before = set(st.names)
    pl.apply(res)
    assert set(st.names) == before


class HealthLab(FakeLab):
    """Muc tieu khoi dong lai trong lan chay dau cua action dau tien co container lien quan."""

    def __init__(self, m, tmp, faults=1):
        super().__init__(m, tmp)
        self.rc, self.faults, self.calls, self.waits = 0, faults, 0, 0

    def related(self, a, t):
        return set() if a in L.PASSIVE else {"c1"}

    def env_state(self):
        return {"c1": ("running", self.rc, str(self.rc))}

    def wait_recovered(self, names, timeout=0):
        self.waits += 1
        return 0.0

    def worker(self, spec, tag):
        out = super().worker(spec, tag)
        self.calls += 1
        if self.faults and spec["kind"] in ("dns", "ports", "http"):
            self.faults -= 1
            self.rc += 1                                              # sap + docker khoi dong lai
            self._units += 1000
        return out


@need_wl
def test_health_gate_retries_env_fault_and_charges_final_attempt_only(tmp_path, monkeypatch):
    monkeypatch.setattr(RS, "nuclei_allowlist", lambda: {"groups": {"tech": {"requests": 3}, "exposure": {"requests": 3}}})
    m = g.resolve("t01", 1)

    def fresh():
        return L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"])

    clean, spent_clean, _ = RN.run_policy(FakeLab(m, tmp_path), fresh(), m, 10 ** 9, "fixed")
    lab = HealthLab(m, tmp_path, faults=1)
    log, spent, _ = RN.run_policy(lab, fresh(), m, 10 ** 9, "fixed")
    f = [e for e in log if e.get("env_fault")]
    assert len(f) == 1 and f[0]["env_retry_cost"] >= 1000 and lab.waits >= 1
    assert spent == spent_clean                                       # chi phi chinh sach khong doi
    assert [(e["action"], e["target"], e["new_facts"]) for e in log] == \
        [(e["action"], e["target"], e["new_facts"]) for e in clean]
    lab2 = HealthLab(m, tmp_path, faults=10)                          # khong hoi phuc -> danh dau, khong lap vo han
    log2, _, _ = RN.run_policy(lab2, fresh(), m, 10 ** 9, "fixed")
    bad = [e for e in log2 if e.get("env") and e["env"]["unrecovered"]]
    assert bad and all(len(e["env"]["attempts"]) == RN.MAX_ENV_RETRY + 1 for e in bad)


@pytest.mark.parametrize("tid,seed", [(t, s) for t in ("t01", "t02", "t03", "t04") for s in (1, 2)])
def test_health_gate_related_containers_are_monitored(tid, seed):
    """Hoi quy: dns_brute tra v2_dns nhung env_containers thieu -> KeyError o lan chay that."""
    m = g.resolve(tid, seed)
    lab = object.__new__(RN.Lab) if hasattr(RN, "Lab") else None
    if lab is None:
        pytest.skip("khong co RN.Lab")
    lab.m = m
    env = set(lab.env_containers())
    tg = ["example.lab", m["proxy"]["ip"], f"{m['proxy']['ip']}:80"] + [h["ip"] for h in m["hosts"]] + \
         [f"http://{e['fqdn']}:{e['port']}" for e in m["endpoints"]]
    for a in L.ORDER:
        for t in tg:
            assert lab.related(a, t) <= env, (a, t)


def test_health_oracle_prober_traffic_excluded_from_cost_and_alerts():
    """Ca 3 dinh dang access log proxy + canh bao Suricata: chi IP attacker duoc tinh."""
    att, hp = RN.ATTACKER_IP, RN.HEALTH_IP
    lines = []
    for ip in (att, hp, "10.10.250.6", "10.10.250.7", att):
        lines += [json.dumps({"client": ip, "uri": "/"}),                       # nginx range_json
                  json.dumps({"ClientHost": ip, "RequestPath": "/"}),           # traefik
                  json.dumps({"request": {"remote_ip": ip, "uri": "/"}})]       # caddy
    assert RN.count_policy_http(lines + ["khong phai json"]) == 6
    eve = [json.dumps({"event_type": "alert", "src_ip": ip, "alert": {"signature_id": 1}})
           for ip in (att, att, hp, hp, hp, "10.10.250.6")] + [json.dumps({"event_type": "http", "src_ip": att})]
    by = RN.split_alerts_by_source(eve)
    assert by == {"attacker": 2, "health": 3, "oracle": 1}
    assert RN.source_role(hp) == "health" and hp != RN.ATTACKER_IP


def test_sniffer_counts_only_attacker_source():
    src = open(os.path.join(ROOT, "scripts", "bridge_sniffer.py"), encoding="utf-8").read()
    assert "if ip[12:16] != att_b:" in src and "(0x15, 0, 1, att_k)" in src    # BPF + kiem lai o userland


@need_wl
def test_guard_stops_before_next_action(tmp_path, monkeypatch):
    monkeypatch.setattr(RS, "nuclei_allowlist", lambda: {"groups": {"tech": {"requests": 3}, "exposure": {"requests": 3}}})
    m = g.resolve("t01", 1)
    calls = {"n": 0}

    def guard():
        calls["n"] += 1
        return "DUNG: C: con 5.9 GB" if calls["n"] > 5 else None

    st = L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"])
    log, spent, stop = RN.run_policy(FakeLab(m, tmp_path), st, m, 10 ** 9, "fixed", guard=guard)
    assert stop.startswith("DUNG") and sum(e["decision"] == "ok" for e in log) == 5 and log[-1]["decision"] == stop


def test_dyn_token_without_digits_is_normalized():
    """Hoi quy (test Adminer chap chon ~2%): nonce base64 ngau nhien KHONG co chu so van phai duoc chuan hoa."""
    for tok in ("cWwwkwOWhCC/LRSfUjkCEA==", "QWxhZGRpbjpvcGVuIHNlc2FtZQ==", "aBcDeFgHiJkLmNoPqR"):
        assert L._DYN.sub("#", f'nonce="{tok}"') == 'nonce="#"', tok
        assert W._DYN.sub("#", f'nonce="{tok}"') == 'nonce="#"', tok
    # tu thuong dai (cung kieu chu) va duong dan van giu: khong lam mat phan biet giua cac trang
    for keep in ("internationalization", "Content-Security-Policy", "/assets/public/images/logo"):
        assert L._DYN.sub("#", keep) == keep, keep


def test_log_entries_carry_state_and_page_digests(tmp_path, monkeypatch):
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    st.cands["https://s:443"] = {"/b", "/a"}
    d1 = RN.state_digest(st)
    st.cands["https://s:443"].add("/c")
    assert RN.state_digest(st)["cands"] != d1["cands"] and RN.state_digest(st)["n_cands"] == 3
    out = {"result": {"pages": [{"path": "/", "resp": {"status": 200, "length": 9, "body_sha256": "abcdef0123"}}]}}
    assert RN.pages_digest(out) == [["/", 200, 9, "abcdef01"]] and RN.pages_digest({"result": []}) is None


def test_unknown_source_alerts_detail():
    """Canh bao chi 'la' khi CA src va dst deu khong thuoc vai tro nao (muc tieu <-> muc tieu)."""
    eve = [json.dumps({"event_type": "alert", "src_ip": "10.10.0.237", "src_port": 443, "dest_ip": "10.10.0.53",
                       "dest_port": 5000, "proto": "TCP", "alert": {"signature_id": 7, "signature": "X"}}),
           json.dumps({"event_type": "alert", "src_ip": RN.ATTACKER_IP, "alert": {"signature_id": 1}})]
    u = RN.unknown_source_alerts(eve)
    assert len(u) == 1 and u[0]["src"] == "10.10.0.237:443" and u[0]["sid"] == 7


def test_response_side_alert_attributed_to_client_role():
    """Hoi quy canary xac nhan t01-s1: 2 canh bao 'GPL WEB_SERVER 403 Forbidden' (sid 2101201) co src = minio console
    10.10.0.68:9001 (PHAN HOI cua muc tieu), dst = oracle 10.10.250.6 -> thuoc oracle, khong phai 'IP la'."""
    resp = lambda dst: json.dumps({"event_type": "alert", "src_ip": "10.10.0.68", "src_port": 9001, "dest_ip": dst,
                                   "dest_port": 39786, "alert": {"signature_id": 2101201}})  # noqa: E731
    eve = [resp("10.10.250.6"), resp("10.10.250.6"), resp(RN.ATTACKER_IP), resp(RN.HEALTH_IP)]
    assert RN.split_alerts_by_source(eve) == {"oracle": 2, "attacker": 1, "health": 1}
    assert RN.unknown_source_alerts(eve) == []
