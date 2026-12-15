"""TASK 42: bộ kiểm hồi quy đọc đúng artefact demo 14/12 (không dựng lab)."""
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import t42_regression as T  # noqa: E402


def test_kill_ok_tren_audit_demo():
    a = T.rows(os.path.join(T.REF, "runs", "fixed_all", "policy_audit.jsonl"))
    assert T.kill_ok(a)
    assert not T.kill_ok(a + [{"decision": "ok"}])
    assert not T.kill_ok(a[:-1])


def test_audit_demo(tmp_path):
    t = T.T42(ROOT, str(tmp_path))
    shutil.copytree(os.path.join(T.REF, "runs"), tmp_path / "runs")
    for n, k in (("greedy_static_B1000", 69), ("fixed_all", 17)):
        ok, det = t.audit(n)
        assert ok and det.startswith(f"{k} ")
