"""EV8: kiem tu dong 40 bien the dev (vector vi tri khong trung, EV7) - chay tren resolve that (khong Docker)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

import ev8_seeds as E  # noqa: E402
from v2 import generate as gen  # noqa: E402


def test_seed_list_locked_and_complete():
    pairs, smoke = E.load_seeds()
    assert len(pairs) == 40 and smoke == 6
    assert {t for t, _ in pairs} == {"t01", "t02", "t03", "t04"} and {s for _, s in pairs} == set(range(1, 11))


def test_duplicate_position_vector_detected():
    real = gen.resolve
    rep = E.check_variants([("t01", 1), ("t01", 2)], resolve=lambda t, s: real("t01", 1))   # 2 lan cung manifest
    assert rep["duplicate_position_vectors"] == [["t01-s1", "t01-s2"]] and not rep["unique_positions"]
    assert E.check_variants([("t01", 1), ("t01", 2)])["unique_positions"]
