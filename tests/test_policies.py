"""Baseline chinh sach (notes/baselines_spec.md) tren lab gia lap tat dinh (FakeLab, khong docker)."""
import ast
import os

import pytest

from v2 import generate as g
from reconf.lib import library as L, policies as P, resources as RS, runner as RN
from test_p4_library import FakeLab, need_wl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(RS, "nuclei_allowlist", lambda: {"groups": {"tech": {"requests": 3}, "exposure": {"requests": 3}}})
    m = g.resolve("t01", 1)

    def fresh():
        return L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"])

    def lab():
        return FakeLab(m, tmp_path)
    full, spent_full, _ = RN.run_policy(lab(), fresh(), m, 10 ** 9, "fixed")
    return m, fresh, lab, spent_full


def _choosers(seed=1):
    return [P.RandomFill(seed), P.GreedyStatic({a: 1.0 + L.NUM[a] % 5 for a in L.ORDER}), P.EpsGreedy(seed),
            P.UCB(r_max=1.0), P.LinUCBCostOnly()]


@need_wl
def test_choosers_never_exceed_budget_and_run(env):
    m, fresh, lab, spent_full = env
    for frac in (1.0, 0.3, 0.05):
        b = max(1, int(spent_full * frac))
        for ch in _choosers():
            st = fresh()
            log, spent, stop = RN.run_policy(lab(), st, m, b, chooser=ch)
            ok = [e for e in log if e["decision"] == "ok"]
            assert spent <= b and ok, ch.name
            assert all(e["spent_after"] <= b for e in ok)
            if frac == 1.0:
                assert stop is None                          # fill: het ung vien, khong dung giua chung


@need_wl
def test_choosers_deterministic_given_seed(env):
    m, fresh, lab, spent_full = env
    b = int(spent_full * 0.3)
    for mk in (lambda: P.RandomFill(7), lambda: P.EpsGreedy(7), lambda: P.UCB(1.0), lambda: P.LinUCBCostOnly(),
               lambda: P.GreedyStatic({"http_probe": 3.0, "cd_generic": 0.5})):
        seqs = []
        for _ in range(2):
            log, _, _ = RN.run_policy(lab(), fresh(), m, b, chooser=mk())
            seqs.append([(e["action"], e["target"]) for e in log if e["decision"] == "ok"])
        assert seqs[0] == seqs[1]


@need_wl
def test_fixed_orders_prefix_property(env):
    m, fresh, lab, _ = env
    for order in (P.PASSIVE_ORDER, P.WORKFLOW_ORDER):
        full, spent_full, stop = RN.run_policy(lab(), fresh(), m, 10 ** 9, "fixed", order=order)
        ex_full = [(e["action"], e["target"]) for e in full if e["decision"] == "ok"]
        assert {a for a, _ in ex_full} <= set(order)
        for frac in (0.5, 0.2):
            b = int(spent_full * frac)
            if b <= 0:
                continue
            log, spent, stop = RN.run_policy(lab(), fresh(), m, b, "fixed", order=order)
            ex = [(e["action"], e["target"]) for e in log if e["decision"] == "ok"]
            assert ex == ex_full[:len(ex)] and spent <= b


@need_wl
def test_subset_runs_only_selected_items(env):
    m, fresh, lab, _ = env
    full, _, _ = RN.run_policy(lab(), fresh(), m, 10 ** 9, "fixed")
    items = [(e["action"], e["target"]) for e in full if e["decision"] == "ok"][:6]
    log, _, _ = RN.run_policy(lab(), fresh(), m, 10 ** 9, chooser=P.Subset(items))
    # Subset chon theo so thu tu action (NUM), fixed theo ORDER -> ip_sweep (27) co the doi cho; chi kiem DUNG tap muc
    assert sorted((e["action"], e["target"]) for e in log if e["decision"] == "ok") == sorted(items)


def test_reward_is_observable_only():
    assert P.reward({"new_facts": [["endpoint", "x"], ["endpoint", "y"]], "actual": 4}) == 0.5
    assert P.reward({"new_facts": [], "actual": 0}) == 0.0


def test_solve_linear_system():
    x = P._solve([[2.0, 1.0], [1.0, 3.0]], [3.0, 5.0])
    assert abs(x[0] - 0.8) < 1e-9 and abs(x[1] - 1.4) < 1e-9


def test_policies_module_never_reads_gt_or_scorer():
    tree = ast.parse(open(os.path.join(ROOT, "src", "reconf", "lib", "policies.py"), encoding="utf-8").read())
    mods = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            mods |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            mods |= {(n.module or "")} | {a.name for a in n.names}
    assert not mods & {"score", "reconf.lib.score", "v2.gt", "gt", "build", "routes"}, mods


def test_registry_matches_locked_list():
    assert sorted(P.REGISTRY) == sorted(["passive_only", "fixed_all", "best_fixed_dev", "workflow_reproduced",
                                         "best_fixed_dev_fill", "oracle_fixed", "random_fill", "greedy_static",
                                         "eps_greedy", "ucb", "linucb_cost_only", "dp_privileged"])
    assert len(P.PREFIX_POLICIES) == 4 and len(P.PER_B_POLICIES) == 8
