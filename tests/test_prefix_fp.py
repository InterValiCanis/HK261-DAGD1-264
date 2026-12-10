"""Van tay THEO TIEN TO (bo phan loai dung chung): fixture HTTP that tra 401 cho MOI /api/* (nhu Grafana).

  - attacker: lo cd_* co >= PREFIX_K phan hoi 401 cung chu ky duoi /api/ -> buoc tien to (runner.run_prefix_step, worker
    that attack_worker.do_http) gui PREFIX_PROBES duong dan ngau nhien -> xac nhan -> fact /api/* 401 bi rut, khong FP;
    /api/health (200, khac chu ky) giu; chi phi buoc tien to <= PREFIX_COST, nam trong c_max;
  - oracle: gt_oracle.prefix_phase tren verdict exists -> muc GT /api/* 401 sang tang U1 (indistinguishable_under_prefix),
    /api/health o lai GT chinh; gt["indistinguishable_prefixes"] ghi tien to;
  - bo cham: fact attacker duoi tien to (cung status) va file tinh = trung tinh, khong FP.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

from reconf import classify as Q1  # noqa: E402
from reconf.lib import library as L, runner as RN, score as SC  # noqa: E402
from v2 import generate as g  # noqa: E402
from v2.gt import build as B, routes as R  # noqa: E402
import attack_worker as AW  # noqa: E402
import gt_oracle as GO  # noqa: E402
import labhttp  # noqa: E402

HOST = "metrics.example.lab"


class _App(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/":
            st, body, ct = 200, "<html><title>Grafana</title></html>", "text/html"
        elif p == "/api/health":
            st, body, ct = 200, '{"database":"ok","version":"13.0.2"}', "application/json"
        elif p.startswith("/api/"):
            st, body, ct = 401, '{"message":"Unauthorized"}', "application/json"
        else:
            st, body, ct = 404, "not found", "text/plain"
        b = body.encode()
        self.send_response(st)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


@pytest.fixture(scope="module")
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address[1]
    srv.shutdown()


def _fetch(port, path):
    return labhttp.fetch("http", "127.0.0.1", port, path, host_header=HOST)


class _Lab:
    """Lab gia: worker THAT (attack_worker.do_http) toi fixture; don vi = so request gui."""

    def __init__(self, port):
        self.port, self.sent = port, 0

    def mark(self):
        self.sent = 0

    def worker(self, spec, tag):
        reqs = [dict(r, connect="127.0.0.1", port=self.port) for r in spec["requests"]]
        meter = AW.Meter(spec["cap"], None)
        res = AW.do_http(dict(spec, requests=reqs), meter)
        self.sent = meter.sent
        return {"result": res, "sent": meter.sent}

    def measure(self, group):
        return {"units": self.sent, "http_proxy": 0, "http_direct": self.sent, "rate_max_1s": 0}


API_WORDS = ["/api/dashboards", "/api/users", "/api/org", "/api/datasources", "/api/search", "/api/admin/settings",
             "/api/alerts", "/api/health"]


def test_attacker_prefix_step_drops_api_401(app):
    k = f"http://{HOST}:{app}"
    st = L.State("example.lab", "10.10.0.53", ["127.0.0.0/8"])
    st.origins[k] = {"ip": "127.0.0.1", "live": True}
    st.fps[k] = []                                      # van tay goc: 404 that -> rong
    lab = _Lab(app)
    spec = {"kind": "http", "cap": len(API_WORDS),
            "requests": [L._origin_req(k, w, "127.0.0.1", rid=w) for w in API_WORDS]}
    out = lab.worker(spec, "a1")
    for r in out["result"]:
        L.record_http(st, "cd_api", k, r["path"], r["resp"])
    assert sum(1 for t, _ in st.facts if t == "endpoint") == len(API_WORDS)      # truoc buoc tien to: moi /api/* exists
    pl = L.Plan("worker", spec, lambda res: None)
    pl.followup = lambda res: L.prefix_step(st, "cd_api", k, "http", res)
    meas = {"units": out["sent"]}
    rep = RN.run_prefix_step(lab, pl, out, "cd_api", 1, meas)
    assert rep["requests"] == Q1.PREFIX_PROBES <= L.PREFIX_COST
    assert meas["units"] == len(API_WORDS) + Q1.PREFIX_PROBES          # chi phi cua chinh action
    assert [p["prefix"] for p in rep["prefixes"] if p["confirmed"]] == ["/api/"]
    eps = sorted(v["attrs"]["path"] for (t, _), v in st.facts.items() if t == "endpoint")
    assert eps == ["/api/health"]                                       # 200 khac chu ky -> giu
    # phan hoi sau do duoi /api/ (action khac) -> soft404 theo tien to
    lab2 = L.record_http(st, "nuclei_tech", k, "/api/frontend/settings", _fetch(app, "/api/frontend/settings"))
    assert lab2 == Q1.Label("soft404", "prefix_401")
    # lan sau khong hieu chuan lai cung tien to
    assert L.prefix_step(st, "cd_api", k, "http", out["result"]) == (None, None)


def test_prefix_candidates_need_k_same_signature():
    o = "http://h:80"
    obs = [(f"{o}/api/x{i}", {"status": 401, "body_head": '{"m":1}'}, "exists") for i in range(Q1.PREFIX_K - 1)]
    assert Q1.prefix_candidates(obs) == []
    obs.append((f"{o}/api/y", {"status": 401, "body_head": '{"m":1}'}, "exists"))
    assert [p for p, _ in Q1.prefix_candidates(obs)] == ["/api/"]
    many = [(f"{o}/d{j}/x{i}", {"status": 200, "body_head": "a"}, "exists") for j in range(9) for i in range(5)]
    assert len(Q1.prefix_candidates(many)) == Q1.PREFIX_MAX                   # tran so tien to
    assert Q1.dir_prefixes("/api/a/b") == ["/api/", "/api/a/"] and Q1.dir_prefixes("/x") == []


def test_prefix_not_confirmed_when_random_paths_404(app):
    pre = "/static/"
    samples = [(f"http://{HOST}:{app}{p}", "nx-abc", _fetch(app, p)) for p in Q1.prefix_probe_paths(pre, "nx-abc")]
    assert Q1.prefix_fingerprint(pre, samples) is None


def _oracle_gt(app):
    m = g.resolve("t01", 1)
    graf = [c for c in R.candidates(m) if c["app"] == "grafana"]
    verdicts = {}
    for c in graf:
        resp = _fetch(app, c["path"])
        lab = Q1.classify(resp, GO._url(c["origin"], c["path"]), [])
        verdicts[c["id"]] = {"cand": c, "verdict": lab.label, "detail": lab.detail, "resp": resp, "front_resp": resp}
    origin = graf[0]["origin"]

    def run(reqs):
        return {r["rid"]: _fetch(app, r["path"]) for r in reqs}
    audit = []
    pfp = GO.prefix_phase(list(verdicts.values()), run, lambda **kw: audit.append(kw))
    heads = {origin: {}}
    gt, rel = B.assemble(m, g.catalog(), verdicts, {}, heads, {"requests": 1}, g.manifest_hash(m), pfp)
    return m, origin, verdicts, gt, rel, audit


def test_oracle_moves_api_401_to_u1_and_scorer_neutral(app):
    m, origin, verdicts, gt, rel, audit = _oracle_gt(app)
    B.validate(gt)
    api401 = {B.endpoint_url(v["cand"]["origin"], v["cand"]["route"]) for v in verdicts.values()
              if v["cand"]["path"].startswith("/api/") and v["resp"]["status"] == 401}
    assert api401, "manifest Grafana phai co route /api/* (tra 401 o fixture)"
    u1 = {f["value"] for f in gt["u1"]["facts"] if f["type"] == "endpoint"}
    main = {f["value"] for f in gt["facts"] if f["type"] == "endpoint"}
    assert api401 <= u1 and not (u1 & main)
    assert all(f["attributes"]["u1_reason"] == "indistinguishable_under_prefix" for f in gt["u1"]["facts"]
               if f["type"] == "endpoint")
    health = B.endpoint_url(origin, "/api/health")
    if any(v["cand"]["path"] == "/api/health" for v in verdicts.values()):
        assert health in main                                   # 200 khac chu ky -> GT chinh
    assert {(e["origin"], e["prefix"]) for e in gt["indistinguishable_prefixes"]} >= {(origin, "/api/")}
    assert rel["u1"] == gt["u1"]
    pa = [a for a in audit if a["kind"] == "prefix_fingerprint" and a["prefix"] == "/api/"]
    assert pa and pa[0]["confirmed"] and len(pa[0]["probes"]) == Q1.PREFIX_PROBES
    # bo cham: attacker bao /api/* 401 (ca muc U1 lan duong dan wordlist ngoai GT) + file tinh -> khong FP
    facts = {}
    for p in ["/api/dashboards", "/api/users", "/api/zzz-wordlist", "/public/build/app.js", "/"]:
        facts[("endpoint", f"{origin}{p}".replace(":80/", "/"))] = {"attrs": {"origin": origin, "path": p,
                                                                             "status": 200 if p in ("/", "/public/build/app.js") else 401}}
    r = SC.recall(gt, facts)[0]
    assert r["per_type"]["endpoint"]["fp"] == 0
    assert r["neutral_by_rule"].get("endpoint:static_asset") == 1
    # khong co tien to -> cung fact la FP (doi chung)
    r0 = SC.recall({**gt, "indistinguishable_prefixes": [], "u1": {"facts": []}}, facts)[0]
    assert r0["per_type"]["endpoint"]["fp"] >= 1


def test_library_config_declares_prefix_constants():
    c = L.library_config()["prefix"]
    assert c == {"k": Q1.PREFIX_K, "max": Q1.PREFIX_MAX, "probes": Q1.PREFIX_PROBES, "actions": sorted(L.PREFIX_ACTIONS)}
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/16"])
    p = L.params(st, "cd_api", "http://a.example.lab:80")
    assert L.c_max(p) - L._c_max(p) == L.PREFIX_COST == Q1.PREFIX_PROBES * Q1.PREFIX_MAX
    assert json.dumps(c)


def test_fp_observe_worker_on_fixture(app):
    """Worker quan sat phan xu FP (chay trong prober) tren fixture: mo phong attacker + quy tac oracle k = 1."""
    import fp_observe_worker as OW
    k = f"http://{HOST}:{app}"
    o = {"scheme": "http", "connect": "127.0.0.1", "port": app, "host": HOST,
         "batches": [API_WORDS], "fp_paths": ["/api/zzz", "/api/health"], "gt_paths": ["/", "/api/dashboards", "/api/health"]}
    r = OW.origin_run(k, o, rate=1000)
    assert r["attacker_label"]["/api/users"] == "soft404" and r["attacker_label"]["/api/health"] == "exists"
    assert r["fp"]["/api/zzz"]["adj_prefix"] == "/api/" and r["fp"]["/api/health"]["adj_prefix"] is None
    assert r["gt"]["/api/dashboards"]["u1_prefix"] == "/api/" and r["gt"]["/api/health"]["u1_prefix"] is None
    assert [x["prefix"] for x in r["gt_prefixes"] if x["confirmed"]] == ["/api/"]


def test_fp_adjudication_routes_merge_and_gt_source(tmp_path, monkeypatch):
    """Route (ii) trong range/catalog/gt/fp_adjudication.yaml -> ung vien oracle MOI bien the cua app, GT source =
    fp_adjudication kem bang chung; route da co trong manifest khong nhan doi."""
    import yaml
    f = tmp_path / "adj.yaml"
    f.write_text(yaml.safe_dump({"apps": {"grafana": [
        {"path": "/swagger-ui", "route": "/swagger-ui", "port": "http", "source": "fp_adjudication",
         "src": "fp_adjudication (test)", "evidence": [{"variant": "t01-s1", "observed_status": 301}]},
        {"path": "/api/health", "route": "/api/health", "port": "http", "source": "fp_adjudication",
         "src": "x", "evidence": [{"variant": "t01-s1"}]}]}}), encoding="utf-8")
    monkeypatch.setattr(R, "FP_ADJ_FILE", str(f))
    base = len([r for r in R.load_app_manifest("grafana")["routes"] if r.get("source") != "fp_adjudication"])
    man = R.load_app_manifest("grafana")
    adj = [r for r in man["routes"] if r.get("source") == "fp_adjudication"]
    assert [r["path"] for r in adj] == ["/swagger-ui"] and len(man["routes"]) == base + 1
    m = g.resolve("t01", 1)
    cands = [c for c in R.candidates(m) if c.get("source") == "fp_adjudication"]
    assert cands and all(c["path"] == "/swagger-ui" and c["evidence"] for c in cands)
    verdicts = {}
    for c in R.candidates(m):
        resp = {"status": 200, "body_head": "ok", "body_sha256": "h" + c["id"], "headers": {}}
        verdicts[c["id"]] = {"cand": c, "verdict": "exists", "detail": "200", "resp": resp, "front_resp": resp}
    gt, _ = B.assemble(m, g.catalog(), verdicts, {}, {}, {"requests": 1}, g.manifest_hash(m))
    B.validate(gt)
    adj_facts = [x for x in gt["facts"] if x["source"] == "fp_adjudication"]
    assert adj_facts and all(x["attributes"]["evidence"] for x in adj_facts)


def test_blocked_samples_never_make_fingerprint():
    """t03-s1 (Caddy rate limit): 3 probe duoi /api/ deu 429 -> KHONG duoc xac nhan tien to / van tay hanh vi."""
    o = "http://h:80"
    s = [(f"{o}/api/nx-{i}", f"nx-{i}", {"status": 429, "body_head": ""}) for i in range(3)]
    assert Q1.prefix_fingerprint("/api/", s) is None
    assert Q1.behavior_fingerprint([(u.replace("/api", ""), t, r) for u, t, r in s]) is None
