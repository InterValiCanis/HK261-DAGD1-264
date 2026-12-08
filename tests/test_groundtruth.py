import os
from collections import Counter

from groundtruth import generate_facts
from loader import load_spec

SPEC = os.path.join(os.path.dirname(__file__), "..", "range", "spec")


def test_oracle_counts():
    idx = generate_facts(load_spec(os.path.join(SPEC, "t01.yaml")))
    got = Counter(getattr(k[0], "value", k[0]) for k in idx)
    expect = {"domain_dns": 2, "ip": 2, "service": 2, "technology": 2, "endpoint": 4, "exposure": 1}
    assert len(idx) == 13, f"tong phai 13, got {len(idx)}"
    assert dict(got) == expect, f"phan ra sai: {dict(got)}"
