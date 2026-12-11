"""P7 pilot runner (scripts/p7_run.py) + hang doi pilot (shard_jobs) + uoc luong gio may: offline, FakeLab."""
import json
import os
import sys

import pytest

from v2 import generate as g
from reconf.lib import library as L, policies as P, resources as RS, runner as RN
from test_p4_library import FakeLab, need_wl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import p7_run as P7  # noqa: E402
import p7_estimate as PE  # noqa: E402
import shard_jobs as SJ  # noqa: E402

TABLES = {"loto": {"t01": {"best_fixed_dev_order": ["ct_log_query", "passive_dns", "http_probe", "cd_generic"],
                           "greedy_static_Y": {a: 1.0 + L.NUM[a] % 5 for a in L.ORDER}, "ucb_r_max": 1.0}},
          "oracle_fixed": {"t01-s1": ["passive_dns", "ct_log_query", "http_probe"]},
          "dp_privileged": {"t01-s1": {str(b): {"items": [["ct_log_query", "x"]], "macro_gain": 0.1}
                                       for b in P7.B_GRID}}}


class CtxLab(FakeLab):
    def __init__(self, root, out, m, work):
        super().__init__(m, out)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(RS, "nuclei_allowlist", lambda: {"groups": {"tech": {"requests": 3}, "exposure": {"requests": 3}}})
    m = g.resolve("t01", 1)
    fresh = lambda: L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"])  # noqa: E731
    lab = lambda: FakeLab(m, tmp_path)  # noqa: E731
    _, spent_full, _ = RN.run_policy(lab(), fresh(), m, 10 ** 9, "fixed")
    return m, fresh, lab, spent_full


def test_make_policy_covers_all_twelve_with_right_behavior():
    for name in P.REGISTRY:
        sp = P7.make_policy(name, "t01-s1", 2500, TABLES)
        fam, beh = P.REGISTRY[name]
        assert sp["kind"] == fam
        if fam == "fixed":
            assert sp["policy"] == ("fixed" if beh == "prefix" else "fixed_fill") and sp["order"]
        else:
            assert sp["chooser"].prefix is False                     # moi chooser deu la fill
    assert P7.make_policy("best_fixed_dev", "t01-s2", 0, TABLES)["order"] == TABLES["loto"]["t01"]["best_fixed_dev_order"]
    assert P7.make_policy("passive_only", "t01-s1", 0, TABLES)["order"] == P.PASSIVE_ORDER
    assert P7.make_policy("workflow_reproduced", "t01-s1", 0, TABLES)["order"] == P.WORKFLOW_ORDER


def test_make_policy_refuses_heldout_and_missing_tables():
    for v in ("t05-s1", "t06-s1"):
        with pytest.raises(ValueError, match="held-out"):
            P7.make_policy("fixed_all", v, P7.B_MAX, TABLES)
    with pytest.raises(ValueError, match="thieu"):
        P7.make_policy("greedy_static", "t02-s1", 1000, TABLES)          # khong co loto[t02]
    with pytest.raises(ValueError, match="thieu"):
        P7.make_policy("dp_privileged", "t01-s2", 1000, TABLES)
    with pytest.raises(SystemExit):
        P7.main(["fixed_all", "t05:1"])


def test_policy_seed_deterministic_and_distinct():
    assert P7.policy_seed("t01-s1", 1000) == P7.policy_seed("t01-s1", 1000)
    assert len({P7.policy_seed(v, b) for v in ("t01-s1", "t01-s2") for b in P7.B_GRID}) == 8
    a = P7.make_policy("random_fill", "t01-s1", 1000, TABLES)["chooser"].seed
    assert a == P7.policy_seed("t01-s1", 1000)


def test_cli_rejects_wrong_budget_shape():
    with pytest.raises(SystemExit):
        P7.main(["fixed_all", "t01:1", "--B", "1000"])                 # tien to chi chay B_MAX
    with pytest.raises(SystemExit):
        P7.main(["random_fill", "t01:1", "--B", "1234"])               # fill: B thuoc luoi


@need_wl
def test_prefix_cut_equals_real_run_at_smaller_budget(env):
    m, fresh, lab, spent_full = env
    for name in ("fixed_all", "workflow_reproduced", "best_fixed_dev"):
        sp = P7.make_policy(name, "t01-s1", spent_full, TABLES)
        stB = fresh()
        logB, spentB, _ = RN.run_policy(lab(), stB, m, spent_full, "fixed", order=sp["order"])
        for frac in (0.05, 0.3, 0.7):
            b = max(1, int(spent_full * frac))
            st = fresh()
            log, spent, _ = RN.run_policy(lab(), st, m, b, "fixed", order=sp["order"])
            k, sp_cut = P7.prefix_cut(logB, b)
            assert sp_cut == spent, (name, frac)
            assert set(P7.facts_upto(stB.facts, k)) == set(st.facts), (name, frac)


def test_prefix_cut_rules():
    log = [{"i": 0, "decision": "ok", "actual": 1, "c_max": 1, "spent_after": 1},
           {"i": 1, "decision": "ok", "actual": 50, "c_max": 100, "spent_after": 51},
           {"i": 2, "decision": "ok", "actual": 10, "c_max": 10, "spent_after": 61},
           {"i": 3, "decision": "budget_exceeded"}]
    assert P7.prefix_cut(log, 100) == (1, 1)            # 1 + 100 > 100 -> dung truoc muc 1
    assert P7.prefix_cut(log, 101) == (3, 61)
    assert P7.prefix_cut(log, 10 ** 6) == (3, 61)       # dung o lan tu choi cua run goc


@need_wl
@pytest.mark.parametrize("name,b", [("fixed_all", P7.B_MAX), ("random_fill", 1000), ("eps_greedy", 2500),
                                    ("oracle_fixed", 1000), ("linucb_cost_only", 1000)])
def test_policy_work_end_to_end_fakelab(env, tmp_path, monkeypatch, name, b):
    import p4_run as P4
    m, *_ = env
    monkeypatch.setattr(P4, "ANCHORS", str(tmp_path / "anchors.jsonl"))
    monkeypatch.setattr(P4, "disk_guard", lambda: None)
    monkeypatch.setattr(L, "library_config_sha256", lambda: "lib")       # allowlist gia lap khong du truong
    monkeypatch.setattr(RS, "nuclei_allowlist_sha256", lambda: "nuc")
    monkeypatch.setattr(P4, "score_state", lambda out, st, edir, res: res.update(
        recall_main={"macro": len(st.facts)}) or res)
    monkeypatch.setattr(P7, "score_facts", lambda gt, rel, f, r: {"macro_main": len(f), "macro_relaxed": len(r)})
    out, edir = tmp_path / "build", tmp_path / "exp"
    out.mkdir()
    edir.mkdir()
    for f in ("gt.json", "gt_relaxed.json"):
        (out / f).write_text("{}", encoding="utf-8")
    res = P7.policy_work(name, "t01-s1", b, TABLES, lab_cls=CtxLab)(str(out), m, str(edir))
    assert res["budget_ok"] and res["spent"] <= b and res["B"] == b
    assert res["audit_anchor"] and os.path.exists(edir / "policy_audit.jsonl")
    rows = [json.loads(x) for x in open(edir / "policy_log.jsonl", encoding="utf-8")]
    assert len(rows) == res["n_invocations"] and all(r["spent_after"] <= b for r in rows)
    if P7.is_prefix(name):
        assert list(res["cuts"]) == [str(x) for x in P7.B_GRID]
        prev = -1
        for x in P7.B_GRID:                                          # tien to: recall khong giam theo B
            assert res["cuts"][str(x)]["spent"] <= x and res["cuts"][str(x)]["macro_main"] >= prev
            prev = res["cuts"][str(x)]["macro_main"]
    else:
        assert "cuts" not in res


def test_pilot_queue_288_jobs_one_machine_per_variant():
    qs = SJ.shard(SJ.PLANS["pilot"], ["p7"], "0" * 40, "pilot")
    jobs = [j for q in qs.values() for j in q["jobs"]]
    assert len(jobs) == 288 and len({j["id"] for j in jobs}) == 288
    where = {}
    for m, q in qs.items():
        for j in q["jobs"]:
            assert where.setdefault(j["variant"], m) == m
            assert j["argv"][0] == "scripts/p7_run.py" and j["variant"].split("-")[0] not in SJ.HELD_OUT
            if j["policy"] in P.PREFIX_POLICIES:
                assert "--B" not in j["argv"]
            else:
                assert int(j["argv"][j["argv"].index("--B") + 1]) in P7.B_GRID
    assert sorted(where) == [f"t0{t}-s{s}" for t in (1, 2, 3, 4) for s in (1, 2)]
    per = {v: sum(1 for j in jobs if j["variant"] == v) for v in where}
    assert set(per.values()) == {4 + 8 * len(P7.B_GRID)}


def test_estimate_counts_and_monotone():
    lib = {f"t0{t}-s{s}": (3600.0, 100000) for t in (1, 2, 3, 4) for s in (1, 2)}
    e = PE.estimate(SJ.PLANS["pilot"], lib, [100.0, 300.0, 700.0])
    assert e["total_jobs"] == 288 and e["overhead_s"]["median"] == 300.0
    for x in e["machines"].values():
        assert x["hours_upper"] >= x["hours_est"] > 0
    assert e["wall_clock_hours_est"] == max(x["hours_est"] for x in e["machines"].values())
