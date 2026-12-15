"""TASK 37a 3a: luot thieu mot log -> khong truy vet duoc; phan tram khong lam tron len."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import t37_trace as T  # noqa: E402


def _man(**f):
    return {"files": {k.replace("__", "/"): {"sha256": v} for k, v in f.items()}}


def test_status_needs_every_raw_log():
    m = _man(logs__a="1", zeek__logs__b="2", www__c="9")
    assert T.status(m, {"1", "2"}) == (True, 2, [])
    assert T.status(m, {"1"}) == (False, 2, ["zeek/logs/b"])
    assert not T.status(_man(www__c="9"), {"9"})[0] and not T.status(None, set())[0]


def test_percent_is_truncated_never_rounded_up():
    assert T.pct(1999, 2000) == "99,9 %" and T.pct(2, 3) == "66,6 %" and T.pct(5, 5) == "100,0 %"
