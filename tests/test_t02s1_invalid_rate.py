"""Tai hien OFFLINE loi lab t02-s1 (Oracle, vong 1): action #155 nuclei_exposure_info @digest.example.lab:8080 bi
invalid_rate vi net_max_1s = 82 > 81 (2R+1). Hinh dang do duoc (lib_log): 366 HTTP + 2 DNS; Nuclei -rl 40 cua so CO DINH
phat theo cum (343/368 khoang cach < 5 ms). Mot cua so truot 1 s chua 2 cum 40 HTTP + 2 goi DNS cua Nuclei -> 82."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]

from reconf.lib import library as L, ratecheck as RC  # noqa: E402

T0 = 1796930000.0


def _lines(dns_in_window=2, gap_between_bursts=0.95):
    ev = [("H", T0 + i * 0.001) for i in range(40)]                                   # cum 1: 40 HTTP trong ~40 ms
    ev += [("H", T0 + gap_between_bursts + i * 0.001) for i in range(40)]            # cum 2 (cua so -rl ke tiep)
    ev += [("D", T0 + 0.5 + i * 0.1) for i in range(dns_in_window)]                  # DNS cua Nuclei giua 2 cum
    out = ["# ts kernel"]
    for k, t in sorted(ev, key=lambda e: e[1]):
        out.append(f"H 10.30.0.68 8080 {t:.6f}" if k == "H" else f"D 10.30.0.53 {t:.6f}")
    return out


def test_two_nuclei_bursts_plus_two_dns_is_82_and_invalid():
    thr = L.rate_threshold("nuclei_exposure_info")
    assert thr == 81 == 2 * L.RATE_LIMIT + 1                     # nguong ngoai le KHONG doi (da khoa)
    mx = RC.max_1s(_lines())
    assert mx == 82 and mx > thr                                 # tai hien dung so do lab -> invalid_rate


def test_without_dns_or_with_one_dns_stays_within_threshold():
    assert RC.max_1s(_lines(dns_in_window=0)) == 80
    assert RC.max_1s(_lines(dns_in_window=1)) == 81 <= L.rate_threshold("nuclei_tech")


def test_bursts_more_than_one_second_apart_never_add_up():
    assert RC.max_1s(_lines(gap_between_bursts=1.05)) == 42     # 40 + 2 DNS
