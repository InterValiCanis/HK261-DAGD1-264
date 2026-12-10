"""U_alpha = (1/|K_eff|) sum_k (TP_k - alpha*FP_k)/|GT_k| (alpha = 1 chinh, 2 do nhay) va cac tang TRUNG TINH:
waf_protected, muc U1-U3 (bo khoi mau so), relaxed_exists o che do strict; FP tren loai GT rong bao rieng.
Moi truong hop: harness (reconf.lib.score) == script kiem doc lap (p4_ceiling_check)."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from reconf.lib import score as SC  # noqa: E402
import p4_ceiling_check as CC  # noqa: E402

O = "http://www.example.lab:80"


def gep(route):
    return {"type": "endpoint", "value": O + route, "attributes": {"origin": O, "route": route}}


def aep(path):
    return {"type": "endpoint", "value": O + path, "attrs": {"origin": O, "path": path}}


def run(gt, facts, relaxed=None, mode="strict", neutral=None):
    fd = {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in facts}
    rd = {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in relaxed or []}
    h = SC.recall(gt, fd, relaxed_facts=rd, mode=mode, neutral=neutral)[0]
    per, ind = CC.independent_all(gt, facts, relaxed, mode, neutral)
    for t in SC.TYPES:
        for k in ("total", "found", "fp", "neutral", "precision"):
            assert h["per_type"][t][k] == per[t][k], (t, k)
    for k in ("K_eff", "macro", "micro", "U", "fp_empty_types"):
        assert h[k] == ind[k], k
    return h


def test_u_alpha_definition_alpha1_main_alpha2_sensitivity():
    gt = {"facts": [gep(f"/r{i}") for i in range(4)] +
          [{"type": "domain_dns", "value": "a.example.lab", "attributes": {}}]}
    facts = [aep("/r0"), aep("/r1"), aep("/junk"), {"type": "domain_dns", "value": "a.example.lab"}]
    h = run(gt, facts)
    # endpoint: (2 - a*1)/4 ; domain_dns: (1 - 0)/1 ; K_eff = 2
    assert h["K_eff"] == 2
    assert h["U"] == {"1": round(((2 - 1) / 4 + 1) / 2, 4), "2": round(((2 - 2) / 4 + 1) / 2, 4)}
    assert h["U"]["1"] == 0.625 and h["U"]["2"] == 0.5


def test_waf_protected_fact_is_neutral_not_fp():
    gt = {"facts": [gep("/a")], "waf_protected": {"facts": [gep("/ftp/secret")]}}
    h = run(gt, [aep("/a"), aep("/ftp/secret")])
    ep = h["per_type"]["endpoint"]
    assert (ep["found"], ep["fp"], ep["neutral"], ep["n_facts"], ep["precision"]) == (1, 0, 1, 1, 1.0)
    assert h["U"] == {"1": 1.0, "2": 1.0}
    # truoc: fact khop muc waf_protected bi tinh FP -> U_1 = 0
    h0 = run({"facts": [gep("/a")]}, [aep("/a"), aep("/ftp/secret")])
    assert h0["per_type"]["endpoint"]["fp"] == 1 and h0["U"]["1"] == 0.0


def test_u1_u3_excluded_items_are_neutral():
    """Muc nhan U1-U3 bo khoi mau so (gt khong con muc do) -> fact attacker khop no la TRUNG TINH, khong FP."""
    full = [gep("/a"), gep("/b"), gep("/login-only")]
    dropped = [f for f in full if f["value"].endswith("/login-only")]
    gt = {"facts": [f for f in full if f not in dropped]}
    h = run(gt, [aep("/a"), aep("/login-only")], neutral=dropped)
    ep = h["per_type"]["endpoint"]
    assert (ep["total"], ep["found"], ep["fp"], ep["neutral"]) == (2, 1, 0, 1)
    assert h["macro"] == 0.5 and h["U"] == {"1": 0.5, "2": 0.5}


def test_fact_matching_counted_and_excluded_counts_as_tp():
    gt = {"facts": [gep("/api/{id}")], "waf_protected": {"facts": [gep("/api/7")]}}
    h = run(gt, [aep("/api/7")])
    assert (h["per_type"]["endpoint"]["found"], h["per_type"]["endpoint"]["neutral"]) == (1, 0)


def test_relaxed_strict_neutral_relaxed_counted():
    main = {"facts": [gep("/a")]}
    rel = {"facts": [gep("/a"), gep("/needs-param")]}
    facts, relaxed = [aep("/a")], [aep("/needs-param"), aep("/boom")]
    s = run(main, facts, relaxed, "strict")
    assert s["per_type"]["endpoint"]["fp"] == 0 and s["per_type"]["endpoint"]["n_facts"] == 1
    s0 = run(main, facts, None, "strict")
    assert {k: v for k, v in s.items() if k != "n_relaxed_facts"} == {k: v for k, v in s0.items() if k != "n_relaxed_facts"}
    r = run(rel, facts, relaxed, "relaxed")
    ep = r["per_type"]["endpoint"]
    assert (ep["total"], ep["found"], ep["fp"]) == (2, 2, 1)          # /boom: relaxed khong khop GT nao -> FP
    assert r["U"] == {"1": 0.5, "2": 0.0}
    assert SC.relaxed_found(rel, main, {(f["type"], f["value"]): {"attrs": f["attrs"]} for f in facts},
                            {(f["type"], f["value"]): {"attrs": f["attrs"]} for f in relaxed})["found"] == 1


def test_relaxed_mode_fact_both_exists_and_relaxed_counted_once():
    rel = {"facts": [gep("/a")]}
    h = run(rel, [aep("/a")], [aep("/a")], "relaxed")
    assert (h["per_type"]["endpoint"]["found"], h["per_type"]["endpoint"]["n_facts"]) == (1, 1)


def test_fp_on_empty_gt_type_reported_separately_both_modes():
    gt = {"facts": [gep("/a")]}
    for mode in SC.MODES:
        h = run(gt, [aep("/a"), {"type": "ip", "value": "10.10.0.9"}], [], mode)
        assert h["fp_empty_types"]["ip"] == 1 and h["K_eff"] == 1 and h["U"] == {"1": 1.0, "2": 1.0}


@pytest.mark.parametrize("mode", SC.MODES)
def test_waf_protected_neutral_in_both_modes(mode):
    gt = {"facts": [gep("/a")], "waf_protected": {"facts": [gep("/w")]}}
    h = run(gt, [aep("/a")], [aep("/w")], mode)
    assert h["per_type"]["endpoint"]["fp"] == 0
    assert h["per_type"]["endpoint"]["neutral"] == (1 if mode == "relaxed" else 0)
