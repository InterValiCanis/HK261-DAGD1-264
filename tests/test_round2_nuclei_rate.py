"""VONG 2 (TASK 14, nhanh round2-prep): Nuclei -rl 19 + -pc 1; bo ngoai le 2R (nguong Nuclei = R + 1 = 41)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]

from reconf.lib import library as L, ratecheck as RC  # noqa: E402

T0 = 1796930000.0


def _lines(rl, dns=2, gap=0.95):
    ev = [("H", T0 + i * 0.001) for i in range(rl)] + [("H", T0 + gap + i * 0.001) for i in range(rl)]
    ev += [("D", T0 + 0.5 + i * 0.1) for i in range(dns)]
    return ["# ts kernel"] + [f"H 10.30.0.68 8080 {t:.6f}" if k == "H" else f"D 10.30.0.53 {t:.6f}"
                              for k, t in sorted(ev, key=lambda e: e[1])]


def test_rl19_two_bursts_plus_dns_within_r_plus_1():
    assert L.nuclei_rl() == 19 == (L.RATE_LIMIT - L.NUCLEI_DNS_MAX) // 2
    mx = RC.max_1s(_lines(L.nuclei_rl()))
    assert mx == 40 <= L.rate_threshold("nuclei_exposure_info") == 41
    assert RC.max_1s(_lines(40)) == 82 > 41                     # hinh dang t02-s1 vong 1 o -rl 40 -> nay bi chan


def test_no_2r_exception():
    for a in ("nuclei_tech", "nuclei_exposure_info", "cd_generic"):
        assert L.rate_threshold(a) == L.RATE_LIMIT + L.WORKER_BURST == 41


def test_runner_nuclei_command_flags():
    src = open(os.path.join(ROOT, "src", "reconf", "lib", "runner.py"), encoding="utf-8").read()
    assert "L.nuclei_flags(" in src                      # lenh Nuclei dung CHUNG bo co da bam vao library_config
    f = L.nuclei_flags()
    assert f["rl"] == 19 and f["pc"] == 1 and f["c"] == 1 and f["bs"] == 1
