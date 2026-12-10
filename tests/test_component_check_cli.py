"""scripts/component_check.py --only <muc> (tang 3: chi chay muc bi anh huong)."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]


def test_component_check_only_option():
    import component_check as CC
    assert CC.parse_only(["x", "--only", "juice,oracle"]) == ["juice", "oracle"]
    assert CC.parse_only(["x", "--only=ghost", "wordpress"]) == ["ghost", "wordpress"]
    assert CC.parse_only(["x"]) == list(CC.CHECKS)
    with pytest.raises(ValueError):
        CC.parse_only(["x", "--only", "nope"])


def test_duration_is_warning_hard_timeout_fails():
    import component_check as CC
    assert CC.BUDGET_S == 120 and CC.HARD_TIMEOUT_S == 600
    r = CC.finalize_result({"ok": True, "seconds": 136.5})            # Azure oracle: cham nhung DUNG
    assert r["ok"] is True and r["slow_warning"] is True and "hard_timeout" not in r
    r = CC.finalize_result({"ok": True, "seconds": 60.0})
    assert r["ok"] is True and r["slow_warning"] is False
    r = CC.finalize_result({"ok": True, "seconds": 601.0})            # treo -> truot
    assert r["ok"] is False and r["hard_timeout"] is True
    assert CC.Budget().s == CC.HARD_TIMEOUT_S                          # vong cho / check() dung tran cung
    md = CC.render({"oracle": CC.finalize_result({"ok": True, "seconds": 136.5, "status": "ok"})})
    assert "136.5 (CANH BAO > 120 s)" in md


def test_oracle_ok_no_longer_uses_120s_budget():
    src = open(os.path.join(ROOT, "scripts", "component_check.py"), encoding="utf-8").read()
    i = src.index('res["ok"] = (r.get("status") == "ok"')
    assert "HARD_TIMEOUT_S" in src[i:i + 300] and "BUDGET_S" not in src[i:i + 300].replace("HARD_TIMEOUT_S", "")
