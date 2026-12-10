"""Chi so chuan hoa theo K_eff (loai co |GT_k| > 0): loai GT rong khong vao mau so, FP cua no bao rieng, khong bao
gio tu gan recall = 1; bang tung loai + micro; U_alpha voi alpha = 1, 2 o |GT| = 1 va |GT| = 200.
Harness (reconf.lib.score) va script kiem doc lap (p4_ceiling_check) phai cho cung ket qua."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from reconf.lib import score as SC  # noqa: E402
from v2.gt import routes as R  # noqa: E402
import p4_ceiling_check as CC  # noqa: E402

O = "http://www.example.lab:80"


def ep_gt(n):
    return [{"type": "endpoint", "value": f"{O}/r{i}", "attributes": {"origin": O, "route": f"/r{i}"}}
            for i in range(n)]


def ep_fact(path):
    return {"type": "endpoint", "value": O + path, "attrs": {"origin": O, "path": path}}


def both(gt_facts, facts):
    """(harness, doc lap) tren cung du lieu."""
    gt = {"facts": gt_facts}
    h = SC.recall(gt, {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in facts})[0]
    g, hits = CC.independent_hits(gt, facts)
    per = {t: {"total": len(g[t]), "found": len(hits[t])} for t in SC.TYPES}
    for t, (fp, ok, _) in CC.independent_fp(gt, facts).items():
        per[t]["fp"] = fp
    return h, CC.independent_metrics(per)


def test_empty_type_with_one_fp_no_division_error_and_not_in_denominator():
    gt = [{"type": "domain_dns", "value": "a.example.lab", "attributes": {}}]
    facts = [{"type": "domain_dns", "value": "a.example.lab"}, {"type": "ip", "value": "10.10.0.9"}]
    h, ind = both(gt, facts)
    assert h["K_eff"] == ind["K_eff"] == 1
    assert h["per_type"]["ip"] == {"total": 0, "found": 0, "fp": 1, "n_facts": 1, "neutral": 0, "precision": 0.0,
                                     "recall": None}
    assert h["fp_empty_types"]["ip"] == ind["fp_empty_types"]["ip"] == 1
    assert h["macro"] == ind["macro"] == 1.0                 # chi domain_dns; ip rong KHONG duoc tinh = 1 hay 0
    assert h["micro"] == ind["micro"] == 1.0
    assert h["U"] == ind["U"] == {"1": 1.0, "2": 1.0}        # FP tren loai rong khong vao U (bao rieng)


def test_all_types_empty_gives_none_not_crash():
    h, ind = both([], [{"type": "ip", "value": "10.10.0.9"}])
    assert h["K_eff"] == ind["K_eff"] == 0
    assert h["macro"] is h["micro"] is None and ind["macro"] is None
    assert h["U"] == ind["U"] == {"1": None, "2": None}
    assert all(p["recall"] is None for p in h["per_type"].values())


@pytest.mark.parametrize("n_gt,tp,fp,u1,u2", [
    (1, 1, 0, 1.0, 1.0),
    (1, 1, 1, 0.0, -1.0),
    (1, 0, 1, -1.0, -2.0),
    (200, 150, 10, 0.7, 0.65),
    (200, 200, 0, 1.0, 1.0),
    (200, 1, 200, -0.995, -1.995),
])
def test_u_alpha_scales_with_gt_size(n_gt, tp, fp, u1, u2):
    facts = [ep_fact(f"/r{i}") for i in range(tp)] + [ep_fact(f"/nope{i}") for i in range(fp)]
    h, ind = both(ep_gt(n_gt), facts)
    assert h["K_eff"] == 1
    assert h["per_type"]["endpoint"]["fp"] == fp
    assert h["U"] == ind["U"] == {"1": u1, "2": u2}
    assert h["macro"] == ind["macro"] == round(tp / n_gt, 4)


def test_duplicate_matches_of_one_gt_item_are_not_fp():
    h, ind = both(ep_gt(1), [ep_fact("/r0"), ep_fact("/r0/")])
    assert h["per_type"]["endpoint"]["fp"] == 0 and h["per_type"]["endpoint"]["precision"] == 1.0
    assert h["U"] == ind["U"]


def test_macro_over_k_eff_and_micro_differ_as_expected():
    gt = ep_gt(200) + [{"type": "ip", "value": "10.10.0.5", "attributes": {}}]
    facts = [ep_fact(f"/r{i}") for i in range(50)]          # endpoint 50/200, ip 0/1
    h, ind = both(gt, facts)
    assert h["K_eff"] == 2
    assert h["macro"] == ind["macro"] == round((50 / 200 + 0) / 2, 4)
    assert h["micro"] == ind["micro"] == round(50 / 201, 4)


def test_route_identifying_query_is_distinct_route_in_both():
    gt = [{"type": "endpoint", "value": O + "/", "attributes": {"origin": O, "route": "/"}}]
    h, ind = both(gt, [ep_fact("/?p=10"), ep_fact("/?utm=1")])
    assert h["per_type"]["endpoint"]["fp"] == 1               # /?p=10 la route rieng; utm khong dinh danh
    assert h["U"] == ind["U"]


def test_checker_route_keys_match_spec():
    assert CC.ROUTE_KEYS == R.ROUTE_QUERY_KEYS


def test_report_table_lists_every_type_and_marks_empty():
    h, _ = both([{"type": "domain_dns", "value": "a.example.lab", "attributes": {}}],
                [{"type": "ip", "value": "10.10.0.9"}])
    md = "\n".join(SC.type_table_md(h))
    for t in SC.TYPES:
        assert f"| {t} |" in md
    assert "n/a (GT rong)" in md and "K_eff = 1" in md and "micro" in md and "ip=1" in md
