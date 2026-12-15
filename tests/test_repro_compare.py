"""TASK 37a 3b: bang so voi pilot bao LECH khi bat ky cot nao khac; script chi nhan bien the dev."""
import os
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "repro"))
import compare as C  # noqa: E402

REF = {"macro": 0.4968, "micro": 0.2174, "spent": 915, "n_invocations": 43}


def test_table_flags_any_difference():
    assert C.table("t01-s1", "x", REF, dict(REF))[1]
    for k in REF:
        md, ok = C.table("t01-s1", "x", REF, dict(REF, **{k: REF[k] + 1}))
        assert not ok and md.count("KHÔNG") == 1


def test_facts_diff_uses_type_and_value_only():
    f = [{"type": "endpoint", "value": "a", "attrs": {"status": 200}}, {"type": "service", "value": "b", "attrs": {}}]
    assert C.facts_diff(f, f[::-1])[1]
    md, ok = C.facts_diff(f, [dict(f[0], attrs={"status": 404}), f[1]])
    assert ok and "khác thuộc tính: 1" in md
    md, ok = C.facts_diff(f, [f[0], dict(f[1], value="c")])
    assert not ok and "thiếu 1, thừa 1" in md


def test_script_rejects_heldout_by_pattern():
    s = open(os.path.join(ROOT, "repro", "reproduce.sh"), encoding="utf-8").read()
    assert "^t0[1-4]-s[12]$" in s and "8c5fa25" in s and "\r" not in s.replace("\r\n", "\n")
