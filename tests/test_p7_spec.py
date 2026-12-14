"""TASK 31a: giá trị báo cáo theo đặc tả (notes/baselines_spec.md #6, #12) và bất biến trên pilot đã chấm."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

PS = pytest.importorskip("p7_pilot_summary")
SUMMARY = os.path.join(ROOT, "exports", "p7", "pilot_summary.json")


def test_spec_oracle_takes_max_of_three():
    raw = {"oracle_fixed": 0.2, "best_fixed_dev_fill": 0.3, "fixed_all": 0.25, "greedy_static": 0.9,
           "dp_privileged": 0.1}
    sv = PS.spec_values(raw)
    assert sv["oracle_fixed"] == (0.3, ["best_fixed_dev_fill"])      # greedy_static KHÔNG thuộc ứng viên #6
    assert sv["dp_privileged"] == (0.9, ["greedy_static"])            # #12: mọi chính sách ở B


def test_spec_keeps_run_when_it_is_max_and_reports_ties():
    raw = {"oracle_fixed": 0.4, "best_fixed_dev_fill": 0.4, "fixed_all": 0.1, "dp_privileged": 0.4}
    sv = PS.spec_values(raw)
    assert sv["oracle_fixed"] == (0.4, ["oracle_fixed", "best_fixed_dev_fill"])
    assert sv["dp_privileged"][0] == 0.4 and "dp_privileged" in sv["dp_privileged"][1]


def test_spec_missing_run_is_none():
    sv = PS.spec_values({"best_fixed_dev_fill": 0.3, "fixed_all": 0.2})
    assert sv["oracle_fixed"] == (None, []) and sv["dp_privileged"] == (None, [])


def test_sid_group():
    assert PS.sid_group(1000002) == "range" and PS.sid_group("1999999") == "range"
    assert PS.sid_group(2101201) == "etgpl" and PS.sid_group(None) == "etgpl"


def test_prefix_cuts_orders_by_connections():
    log = [{"decision": "ok", "action": "ct_log_query", "spent_after": 1, "measure": {"syn": 1}},
           {"decision": "ok", "action": "ports_web", "spent_after": 500, "measure": {"syn": 2}},
           {"decision": "ok", "action": "http_probe", "spent_after": 2000, "measure": {"syn": 1}}]
    conns = [(10.0, 11.0), (12.0, 12.5), (20.0, 21.0)]                 # ct_log_query: Zeek không thấy; không DNS
    al = {"suricata": [11.5, 15.0, 20.5], "suricata_range": [], "suricata_etgpl": [11.5, 15.0, 20.5], "zeek": []}
    cu = PS.prefix_cuts(log, conns, al, 0.0, 30.0)
    assert cu["mismatch"] == 0
    c = cu["1000"]                                                     # tới ports_web (k = 2 lần gọi)
    assert c["k"] == 2 and c["T_lo"] == 12.5 and c["T_hi"] == 20.0
    assert c["suricata"] == {"point": 2, "lo": 1, "hi": 2, "na": None}  # khoảng giữa thuộc đuôi lần gọi k
    assert cu["2500"]["full_run"] and cu["2500"]["suricata"]["point"] == 3


@pytest.mark.skipif(not os.path.exists(SUMMARY), reason="chưa có pilot_summary.json")
def test_pilot_invariants_hold():
    res = json.load(open(SUMMARY, encoding="utf-8"))
    inv = res["invariants"]
    assert len(inv["oracle_ge_bfd"]) == 32 and len(inv["dp_ge_all"]) == 32
    bad = [r for k in ("oracle_ge_bfd", "dp_ge_all") for r in inv[k] if not r["ok"]]
    assert not bad, bad
    for v, x in res["variants"].items():
        for B in map(str, res["B_grid"]):
            feas = [x[p][B]["macro"] for p in res["policies"] if x[p].get(B)]
            assert x["dp_privileged"][B]["macro_spec"] >= max(feas) - 1e-12
            assert x["oracle_fixed"][B]["macro_spec"] >= x["best_fixed_dev"][B]["macro"] - 1e-12


def test_prefix_k_uses_gateway_cmax_rule():
    # (spent_after, t, macro, spent_trước + c_max, ok) — giống p7_run.prefix_cut
    curve = [(1, 0.1, 0.1, 1, True), (111, 1.0, 0.25, 222, True), (120, 2.0, 0.31, 2370, True),
             (2126, 9.0, 0.32, 4135, True), (None, 9.5, None, None, False), (2200, 10.0, 0.5, 2300, True)]
    assert PS.prefix_k(curve, 1000) == 2          # ip_sweep: chi phí thực 9 nhưng c_max 2259 -> Gateway từ chối
    assert PS.prefix_k(curve, 2500) == 3
    assert PS.prefix_k(curve, 10000) == 4         # dừng ở mục đầu tiên không ok
    assert PS.at_budget({"curve": curve}, 1000) == (0.25, 111, 1.0)
