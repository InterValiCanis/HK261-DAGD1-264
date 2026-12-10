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
