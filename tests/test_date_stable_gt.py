"""GT bat bien theo ngay chay oracle: Juice Shop xoay log theo ngay (/support/logs/access.log.YYYY-MM-DD). Bo chuan
hoa DUNG CHUNG (routes.normalize_route) dua ngay -> {date} cho oracle (GT) va bo cham (fact attacker).
Fixture: cung topology, oracle chay o hai ngay khac nhau (ten log + than trang liet ke khac) -> gt.json giong het."""
import copy
import json

import pytest

from reconf.lib import score as SC
from reconf.schema.canonical import canon_url
from v2 import generate as g
from v2.gt import routes as R, build as B

LOGS = "/support/logs"


def _listing_body(day):
    return ("<html><title>listing directory /support/logs</title><ul id=\"files\">"
            f"<li><a href=\"/support/logs/access.log.{day}\">access.log.{day}</a> 10:4{day[-1]}</li>"
            "<li><a href=\"/support/logs/audit.json\">audit.json</a></li></ul></html>")


def _gt_on(day, tid="t01", seed=1):
    """Oracle gia lap ngay `day`: moi ung vien 200; /support/logs la trang liet ke chua access.log.<day>."""
    m = g.resolve(tid, seed)
    verdicts, listing = {}, {}
    for c in R.candidates(m):
        body = _listing_body(day) if c["path"] == LOGS else ("Index of /" if c["listing"] else "ok")
        resp = {"status": 200, "body_head": body, "body_sha256": f"sha-{c['id']}-{day if c['path'] == LOGS else ''}",
                "headers": {"server": "nginx/1.27.5"}}
        verdicts[c["id"]] = {"cand": c, "verdict": "exists", "detail": "200", "resp": resp, "front_resp": resp,
                             "front_verdict": "exists", "via_backend": False}
        if c["path"] == LOGS:
            for i, p in enumerate((f"{LOGS}/access.log.{day}", f"{LOGS}/audit.json")):
                nc = {**c, "id": f"L{i}_{c['id']}", "path": p, "route": R.normalize_route(p), "listing": False,
                      "tags": [], "from_listing": c["path"], "src": f"directory listing {c['path']} (oracle)"}
                r2 = {"status": 200, "body_head": "log", "body_sha256": f"log-{day}-{i}", "headers": {}}
                listing[nc["id"]] = {"cand": nc, "verdict": "exists", "detail": "200", "resp": r2, "front_resp": r2,
                                     "front_verdict": "exists", "via_backend": False}
    heads = {c["origin"]: verdicts[c["id"]]["resp"]["headers"] for c in R.candidates(m) if c["path"] == "/"}
    return B.assemble(m, g.catalog(), verdicts, listing, heads, {"requests": len(verdicts)}, g.manifest_hash(m))


@pytest.mark.parametrize("path,norm", [
    ("/support/logs/access.log.2026-12-10", "/support/logs/access.log.{date}"),
    ("/logs/error-2026_01_31.log", "/logs/error-{date}.log"),
    ("/b/backup.20261210.sql", "/b/backup.{date}.sql"),
    ("/r/2026.12.10", "/r/{date}"),
    ("/x/2026-13-01.log", "/x/2026-13-01.log"),           # thang 13: khong phai ngay
    ("/x/2026-12_10", "/x/2026-12_10"),                   # phan cach khong dong nhat
    ("/x/v1.2.3", "/x/v1.2.3"),
    ("/api/20261210", "/api/{id}"),                       # doan toan so: {id} (truoc)
])
def test_shared_date_normalization(path, norm):
    assert R.normalize_route(path) == norm


def test_gt_identical_on_two_dates():
    a, ra = _gt_on("2026-12-10")
    b, rb = _gt_on("2027-01-02")
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    assert json.dumps(ra, sort_keys=True) == json.dumps(rb, sort_keys=True)
    vals = {f["value"] for f in a["facts"]}
    assert "https://store.example.lab/support/logs/access.log.{date}" in vals
    assert not any("2026-12-10" in json.dumps(f) for f in a["facts"])
    B.validate(a) and B.validate(ra)


def test_scorer_matches_any_date_against_date_gt():
    gt, _ = _gt_on("2026-12-10")
    o = "https://store.example.lab:443"
    for day in ("2026-12-10", "2031-07-04"):
        p = f"{LOGS}/access.log.{day}"
        facts = {("endpoint", canon_url(o + p)): {"attrs": {"origin": o, "path": p}}}
        _, hits, _ = SC.recall(gt, facts)
        assert hits["endpoint"].get("https://store.example.lab/support/logs/access.log.{date}"), day


def test_renormalize_legacy_gt_equals_new_and_is_idempotent():
    new, rel_new = _gt_on("2026-12-10")
    legacy = copy.deepcopy(new)
    for f in legacy["facts"]:                          # GT lap truoc {date}: ngay that trong route/value/sample_path
        if f["type"] == "endpoint" and "{date}" in f["value"]:
            f["value"] = f["value"].replace("{date}", "2026-12-10")
            f["attributes"]["route"] = f["attributes"]["route"].replace("{date}", "2026-12-10")
            f["attributes"]["sample_path"] = f["attributes"]["sample_path"].replace("{date}", "2026-12-10")
        if f["type"] == "exposure" and "endpoint" in f["attributes"]:
            f["attributes"]["evidence"]["body_sha256"] = "legacy"
    re_gt, changes = B.renormalize(legacy)
    assert json.dumps(re_gt, sort_keys=True) == json.dumps(new, sort_keys=True)
    assert [c["new"] for c in changes] == ["https://store.example.lab/support/logs/access.log.{date}"]
    again, ch2 = B.renormalize(re_gt)
    assert again == re_gt and ch2 == []
    rel2, _ = B.renormalize(rel_new, main=re_gt)
    assert json.dumps(rel2, sort_keys=True) == json.dumps(rel_new, sort_keys=True)


def test_renormalize_merges_two_dates_into_one_item():
    new, _ = _gt_on("2026-12-10")
    legacy = copy.deepcopy(new)
    ep = next(f for f in legacy["facts"] if f["value"].endswith("access.log.{date}"))
    d1, d2 = copy.deepcopy(ep), copy.deepcopy(ep)
    for f, day in ((d1, "2026-12-09"), (d2, "2026-12-10")):
        f["value"] = f["value"].replace("{date}", day)
        f["attributes"]["route"] = f["attributes"]["route"].replace("{date}", day)
    legacy["facts"] = [f for f in legacy["facts"] if f is not ep] + [d1, d2]
    legacy["counts"]["endpoint"] += 1
    re_gt, changes = B.renormalize(legacy)
    assert re_gt["counts"] == new["counts"] and len(changes) == 2
