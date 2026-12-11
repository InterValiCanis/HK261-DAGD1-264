"""13b: runner ghi tap fact QUAN SAT DUOC moi lan goi (observed_facts) - chi them log, KHONG doi hanh vi."""
import pytest

from v2 import generate as g
from reconf.lib import library as L, resources as RS, runner as RN
from test_p4_library import FakeLab, need_wl


class NoObserve(L.State):
    """State 'truoc 13b': observed luon None (gan bi bo qua) -> add_fact nhu cu."""
    @property
    def observed(self):
        return None

    @observed.setter
    def observed(self, v):
        pass


def _run(tmp_path, cls):
    m = g.resolve("t01", 1)
    st = cls(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"])
    log, spent, stop = RN.run_policy(FakeLab(m, tmp_path), st, m, 10 ** 9, "fixed")
    return log, spent, st


@need_wl
def test_observed_facts_logged_without_changing_behavior(tmp_path, monkeypatch):
    monkeypatch.setattr(RS, "nuclei_allowlist", lambda: {"groups": {"tech": {"requests": 3}, "exposure": {"requests": 3}}})
    new, sp_new, st_new = _run(tmp_path, L.State)
    old, sp_old, st_old = _run(tmp_path, NoObserve)
    key = lambda log: [(e["action"], e["target"], e["decision"], e.get("actual"), e.get("new_facts")) for e in log]  # noqa: E731
    assert key(new) == key(old) and sp_new == sp_old            # cung chuoi request, chi phi, fact moi
    assert st_new.facts == st_old.facts
    ok = [e for e in new if e["decision"] == "ok"]
    assert all(set(map(tuple, e["new_facts"])) <= set(map(tuple, e["observed_facts"])) for e in ok)
    assert any(len(e["observed_facts"]) > len(e["new_facts"]) for e in ok)   # co lan goi thay lai fact da biet
    assert st_new.observed is None                              # tat sau moi lan goi
