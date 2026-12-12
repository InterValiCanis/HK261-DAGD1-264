"""TASK 28 (+ bo sung): worker ton trong 429 / Retry-After, toc do theo origin kieu AIMD (changelog muc 25). Offline."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
import attack_worker as AW  # noqa: E402
from reconf.lib import library as L  # noqa: E402
from reconf.lib import runner as RN  # noqa: E402


class Clock:
    def __init__(self):
        self.t, self.slept = 0.0, []

    def __call__(self):
        return self.t

    def sleep(self, d):
        self.slept.append(round(d, 6))
        self.t += d


def _meter(rate=40.0, cap=10000):
    c = Clock()
    return AW.Meter(cap, rate, clock=c, sleep=c.sleep), c


R = {"scheme": "https", "connect": "10.9.0.5", "port": 443, "path": "/x", "host": "a.zz.lab"}
K = "https://a.zz.lab:443"


def test_constants_match_library_and_changelog():
    assert (AW.AIMD_DECREASE, AW.AIMD_MIN_RATE, AW.AIMD_RECOVER_N, AW.AIMD_INCREASE, AW.RETRY_AFTER_CAP_S,
            AW.RETRY_429) == (L.AIMD_DECREASE, L.AIMD_MIN_RATE, L.AIMD_RECOVER_N, L.AIMD_INCREASE,
                              L.RETRY_AFTER_CAP_S, L.RETRY_429) == (0.5, 1.0, 20, 1.25, 60.0, 1)
    assert L.library_config()["aimd"]["retry_429"] == 1


def test_429_with_retry_after_halves_waits_and_retries_once(monkeypatch):
    seq = iter([{"status": 429, "headers": {"retry-after": "3"}}, {"status": 200, "headers": {}}])
    monkeypatch.setattr(AW, "fetch", lambda *a, **k: dict(next(seq)))
    m, c = _meter()
    res = AW._get(m, R)
    assert res["status"] == 200 and res["retried_429"] and m.sent == 2 and m.n429 == 1
    assert m.orate[AW.origin_key(R)] == 20.0 and 3.0 in c.slept
    seq2 = iter([{"status": 429, "headers": {}}, {"status": 429, "headers": {}}])
    monkeypatch.setattr(AW, "fetch", lambda *a, **k: dict(next(seq2)))
    res = AW._get(m, R)                                     # 429 hai lan: thu lai DUNG 1 lan, khong hon
    assert res["status"] == 429 and m.sent == 4 and m.orate[K] == 5.0


def test_retry_after_parsing_and_cap():
    assert AW.retry_after_s("7") == 7.0 and AW.retry_after_s("999") == 60.0 and AW.retry_after_s("-3") == 0.0
    assert AW.retry_after_s("Wed, 21 Oct 2015 07:28:10 GMT", now=1445412480.0) == 10.0
    assert AW.retry_after_s("garbage") is None and AW.retry_after_s(None) is None


def test_no_429_origin_sequence_and_timing_unchanged(monkeypatch):
    """Origin khong tra 429: thoi diem gui y nhu bo dem cu (chi nhip toan cuc R)."""
    monkeypatch.setattr(AW, "fetch", lambda *a, **k: {"status": 200, "headers": {}})
    m, c = _meter()
    for _ in range(100):
        AW._get(m, R)
    assert m.orate == {} and m.sent == 100
    ref = [round(i / 40.0, 9) for i in range(100)]
    assert [round(s, 9) for s in m.stamps] == ref


def test_rate_recovers_to_R_after_20_ok_each_step(monkeypatch):
    m, c = _meter()
    m.on_status(K, {"status": 429, "headers": {}})
    m.on_status(K, {"status": 429, "headers": {}})
    assert m.orate[K] == 10.0
    steps = []
    for _ in range(200):
        m.on_status(K, {"status": 200})
        steps.append(m.orate.get(K))
    assert steps[18] == 10.0 and steps[19] == 12.5                     # sau dung 20 phan hoi lien tiep
    assert K not in m.orate                                            # hoi ve R -> bo nhip rieng
    m2, _ = _meter()
    m2.on_status(K, {"status": 429, "headers": {}})
    for _ in range(19):
        m2.on_status(K, {"status": 200})
    m2.on_status(K, {"status": 429, "headers": {}})                    # 429 dat lai dem lien tiep
    assert m2.orate[K] == 10.0 and m2.okrun[K] == 0


def test_min_rate_floor_and_slow_pacing_only_for_throttled_origin(monkeypatch):
    m, c = _meter()
    for _ in range(10):
        m.on_status(K, {"status": 429, "headers": {}})
    assert m.orate[K] == 1.0
    t0 = c.t
    m.take(K)
    m.take(K)
    assert round(c.t - t0, 6) >= 1.0                                   # 1 req/s cho origin bi han che
    other = "http://b.zz.lab:80"
    t1 = c.t
    m.take(other)
    m.take(other)
    assert round(c.t - t1, 6) <= 1 / 40 + 1e-9                         # origin khac giu nhip R


def test_controller_keeps_rates_across_actions_and_nuclei_rl():
    st = L.State("zz.lab", None, ["10.9.0.0/24"])
    RN._keep_rates(st, {"origin_rates": {}}, {"origin_rates": {K: 10.0}})
    assert st.origin_rates == {K: 10.0}
    RN._keep_rates(st, {"origin_rates": {K: 10.0}}, {"origin_rates": {}})   # worker tra vang -> da hoi R
    assert st.origin_rates == {}
    assert L.nuclei_rl(40) == 19 and L.nuclei_rl(10) == 4 and L.nuclei_rl(1) == 1


def test_c_max_doubles_for_http_worker_actions():
    st = L.State("zz.lab", None, ["10.9.0.0/24"])
    k = "http://a.zz.lab:80"
    st.origins[k] = {"ip": "10.9.0.5", "live": True}
    p = L.params(st, "crawl_shallow", k)
    assert L.c_max(p) == (20 + L.SHORT_COST) * 2 + L.step_cost("crawl_shallow")
    assert L.step_cost("crawl_shallow") % 2 == 0 and L.retry_mult("ip_sweep") == 1


def test_no_429_do_http_requests_timing_cost_unchanged_even_with_other_origin_throttled(monkeypatch):
    """(b) TASK 28 sua: origin khong tra 429 -> chuoi request, thoi diem va chi phi THUC KHONG doi (ke ca khi spec mang
    toc do giam cua MOT origin khac)."""
    paths = []
    monkeypatch.setattr(AW, "fetch", lambda s, c, p, path, h=None, **k: paths.append(path) or {"status": 200, "headers": {}})
    reqs = [dict(R, path=f"/p{i}") for i in range(60)]
    runs = []
    for rates in ({}, {"http://other.zz.lab:80": 2.0}):
        paths.clear()
        m, c = _meter()
        m.orate = dict(rates)
        AW.do_http({"requests": reqs}, m)
        runs.append((list(paths), [round(s, 9) for s in m.stamps], m.sent, m.n429))
    assert runs[0] == runs[1] and runs[0][2] == 60 and runs[0][3] == 0
    assert runs[0][1] == [round(i / 40.0, 9) for i in range(60)]
