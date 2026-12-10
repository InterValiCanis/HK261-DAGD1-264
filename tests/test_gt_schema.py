"""gt.json: schema, nguon tung tang, chi giu endpoint/exposure da xac nhan (khong can docker: phan hoi gia lap)."""
import glob, json, os

import pytest

from v2 import generate as g
from v2.gt import routes as R, build as B

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


LAB = {200: ("exists", "200"), 404: ("absent", "404"), 500: ("relaxed_exists", "http_500"), 502: ("error", "http_502")}


def _fake_gt(tid="t04", seed=1, status_for=lambda c: 200, backend_for=lambda c: False, relaxed=False):
    m = g.resolve(tid, seed)
    verdicts = {}
    for c in R.candidates(m):
        st = status_for(c)
        body = "# HELP x\n# TYPE x counter" if "metrics_unauth" in c["tags"] else "Index of /" if c["listing"] else "ok"
        resp = {"status": st, "body_head": body, "body_sha256": "h" + c["id"], "headers": {"server": "nginx/1.27.5"}}
        lab, det = LAB[st]
        verdicts[c["id"]] = {"cand": c, "verdict": lab, "detail": det, "resp": resp, "front_resp": resp,
                             "front_verdict": "blocked" if backend_for(c) else lab, "via_backend": backend_for(c)}
    heads = {c["origin"]: verdicts[c["id"]]["resp"]["headers"] for c in R.candidates(m) if c["path"] == "/"}
    gt, rel = B.assemble(m, g.catalog(), verdicts, {}, heads, {"requests": len(verdicts)}, g.manifest_hash(m))
    return (m, gt, rel) if relaxed else (m, gt)


def test_waf_protected_tier_not_in_main_and_relaxed_superset():
    m, gt, rel = _fake_gt("t01", 1, status_for=lambda c: 500 if c["path"].endswith("security-question") else 200,
                          backend_for=lambda c: "/ftp/" in c["path"], relaxed=True)
    assert B.validate(gt) and B.validate(rel)
    main = {f["value"] for f in gt["facts"] if f["type"] == "endpoint"}
    wp = {f["value"] for f in gt["waf_protected"]["facts"]}
    assert wp and not main & wp                                   # Q2: tang rieng, khong vao mau so recall
    rel_ep = {f["value"] for f in rel["facts"] if f["type"] == "endpoint"}
    assert main < rel_ep and rel["relaxed_added"] == len(rel_ep - main) > 0      # Q3
    assert all(f["attributes"]["label"] == "relaxed_exists" for f in rel["facts"] if f["value"] in rel_ep - main)
    assert gt["tier"] == "main" and rel["tier"] == "relaxed"


def test_relaxed_tier_accepts_legacy_error_verdict():
    """Audit/GT lap truoc khi co nhan relaxed_exists ('error', http_500) -> cung tang relaxed (doc lai offline)."""
    m = g.resolve("t01", 1)
    c = next(c for c in R.candidates(m) if c["path"] != "/")
    resp = {"status": 500, "body_head": "e", "body_sha256": "x", "headers": {}}
    for lab in (("error", "http_500"), ("relaxed_exists", "http_500")):
        v = {c["id"]: {"cand": c, "verdict": lab[0], "detail": lab[1], "resp": resp, "front_resp": resp,
                       "front_verdict": lab[0], "via_backend": False}}
        _, rel = B.assemble(m, g.catalog(), v, {}, {}, {"requests": 1}, g.manifest_hash(m))
        assert rel["relaxed_added"] == 1


@pytest.mark.parametrize("tid", ["t01", "t02", "t03", "t04"])
def test_schema_valid_and_sources(tid):
    m, gt = _fake_gt(tid)
    assert B.validate(gt)
    src = {}
    for f in gt["facts"]:
        src.setdefault(f["type"], set()).add(f["source"])
    assert src == {"domain_dns": {"construction"}, "ip": {"construction"}, "service": {"construction"},
                   "technology": {"catalog"}, "exposure": {"exposure_rules"},
                   "endpoint": src["endpoint"] & {"route_manifest", "fp_adjudication"}}
    assert "route_manifest" in src["endpoint"]                 # fp_adjudication: kiem toan GT (kem bang chung)
    for f in gt["facts"]:
        if f["type"] == "endpoint":
            assert f["attributes"]["src"] and f["attributes"]["manifest"].startswith("range/catalog/gt/")


def test_only_verified_endpoints_and_exposures_kept():
    m, gt = _fake_gt("t04", 1, status_for=lambda c: 404 if "metrics" in c["path"] else 200)
    urls = {f["value"] for f in gt["facts"] if f["type"] == "endpoint"}
    assert not any("/metrics" in u for u in urls)
    assert not any(f["attributes"].get("rule") == "metrics_unauth" for f in gt["facts"] if f["type"] == "exposure")
    m, gt = _fake_gt("t04", 1)
    exp = [f for f in gt["facts"] if f["type"] == "exposure"]
    assert any(f["attributes"]["rule"] == "metrics_unauth" for f in exp)
    assert any(f["value"].startswith("version_disclosure:") and "#header:server" in f["value"] for f in exp)


def test_t04_single_front_ip_and_technology_from_catalog():
    m, gt = _fake_gt("t04", 2)
    ips = {f["value"] for f in gt["facts"] if f["type"] == "ip"}
    assert ips == {m["proxy"]["ip"], m["dns"]["ip"]}
    tech = {f["value"]: f for f in gt["facts"] if f["type"] == "technology"}
    prods = g.catalog()["products"]
    want = {"nginx"} | {prods[h["app"]]["product"] for h in m["hosts"]} |         {prods[h["app"]]["server"] for h in m["hosts"] if prods[h["app"]].get("server")}
    assert want <= set(tech)
    assert all(f["attributes"]["versions"] is not None for f in tech.values())


def test_validate_rejects_bad_fact():
    m, gt = _fake_gt("t01")
    bad = json.loads(json.dumps(gt))
    bad["facts"].append({"type": "endpoint", "value": "http://x/", "source": "guess", "attributes": {"src": "x"}})
    bad["counts"]["endpoint"] += 1
    with pytest.raises(AssertionError):
        B.validate(bad)
    dup = json.loads(json.dumps(gt))
    dup["facts"].append(dup["facts"][0])
    with pytest.raises(AssertionError):
        B.validate(dup)


@pytest.mark.parametrize("path", sorted(glob.glob(os.path.join(ROOT, "exports", "p4", "*", "gt*.json"))))
def test_exported_gt_valid(path):
    with open(path, encoding="utf-8") as fh:
        assert B.validate(json.load(fh))
