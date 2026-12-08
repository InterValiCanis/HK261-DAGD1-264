"""gt.json: schema, nguon tung tang, chi giu endpoint/exposure da xac nhan (khong can docker: phan hoi gia lap)."""
import glob, json, os

import pytest

from v2 import generate as g
from v2.gt import routes as R, build as B

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fake_gt(tid="t04", seed=1, status_for=lambda c: 200):
    m = g.resolve(tid, seed)
    verdicts = {}
    for c in R.candidates(m):
        st = status_for(c)
        body = "# HELP x\n# TYPE x counter" if "metrics_unauth" in c["tags"] else "Index of /" if c["listing"] else "ok"
        resp = {"status": st, "body_head": body, "body_sha256": "h" + c["id"], "headers": {"server": "nginx/1.27.5"}}
        verdicts[c["id"]] = {"cand": c, "verdict": "exists" if st == 200 else "absent", "resp": resp,
                             "front_resp": resp, "front_verdict": "exists" if st == 200 else "absent"}
    heads = {c["origin"]: verdicts[c["id"]]["resp"]["headers"] for c in R.candidates(m) if c["path"] == "/"}
    return m, B.assemble(m, g.catalog(), verdicts, {}, heads, {"requests": len(verdicts)}, g.manifest_hash(m))


@pytest.mark.parametrize("tid", ["t01", "t02", "t03", "t04"])
def test_schema_valid_and_sources(tid):
    m, gt = _fake_gt(tid)
    assert B.validate(gt)
    src = {f["type"]: f["source"] for f in gt["facts"]}
    assert src == {"domain_dns": "construction", "ip": "construction", "service": "construction",
                   "technology": "catalog", "endpoint": "route_manifest", "exposure": "exposure_rules"}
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
    assert {"nginx", "wordpress", "grafana", "juice-shop", "prometheus", "adminer", "apache"} <= set(tech)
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


@pytest.mark.parametrize("path", sorted(glob.glob(os.path.join(ROOT, "exports", "gt", "*", "gt.json"))))
def test_exported_gt_valid(path):
    with open(path, encoding="utf-8") as fh:
        assert B.validate(json.load(fh))
