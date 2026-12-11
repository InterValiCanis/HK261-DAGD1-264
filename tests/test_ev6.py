"""EV6 (TASK 18b): lich xen ke, bo dem su kien 3 cam bien, MWU chinh xac + Holm + A12 (khong scipy) - offline."""
import json
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import ev6_run as E  # noqa: E402
import compose as C  # noqa: E402

ATT = "10.10.0.9"


def test_schedule_interleaves_rates():
    s = E.schedule()
    assert len(s) == 20 and [r for _, r in s[:4]] == [40, 5, 40, 5]
    assert sorted({i for i, _ in s}) == list(range(1, 11))


def test_zeek_pinned_6_0_with_scan():
    assert C._ZEEK.endswith("0e2627b9cdad9a3c6f130f67693f79da822cfff61d7c995b575d104454f0f070")
    svc = C.sensor_services("10.10.0.0/24")["zeek"]
    assert "misc/scan" in svc["command"][-1]


def test_count_suricata_window_and_source():
    ev = lambda ts, src, sid, sport=1: json.dumps({"event_type": "alert", "timestamp": ts, "src_ip": src,  # noqa: E731
                                                   "src_port": sport, "dest_ip": "10.10.0.5", "dest_port": 80,
                                                   "proto": "TCP", "alert": {"signature_id": sid, "severity": 2}})
    lines = [ev("2026-12-11T10:00:05.000000+0000", ATT, 1), ev("2026-12-11T10:00:06.000000+0000", ATT, 2, 2),
             ev("2026-12-11T10:00:06.000000+0000", "10.10.0.7", 3),               # oracle/health: khong tinh
             ev("2026-12-11T09:59:00.000000+0000", ATT, 4),                       # ngoai cua so
             json.dumps({"event_type": "flow", "src_ip": ATT})]
    t0 = E._iso_ts("2026-12-11T10:00:00+00:00")
    assert E.count_suricata(lines, ATT, t0, t0 + 60) == 2


def test_count_zeek_scan_notices():
    hdr = "#fields\tts\tnote\tmsg\tsrc"
    lines = [hdr, f"100.5\tScan::Port_Scan\tx\t{ATT}", f"101.0\tScan::Address_Scan\tx\t{ATT}",
             f"102.0\tWeird::Activity\tx\t{ATT}", "103.0\tScan::Port_Scan\tx\t10.10.0.7", f"500.0\tScan::Port_Scan\tx\t{ATT}"]
    assert E.count_zeek(lines, ATT, 100.0, 200.0) == 2


def test_count_crs_excludes_meta_rules():
    rec = lambda ids: json.dumps({"transaction": {"messages": [{"details": {"ruleId": r, "severity": "2"}}  # noqa: E731
                                                              for r in ids]}})
    assert E.count_crs([rec(["930130", "949110"]), "noise line", rec(["913100", "980130"])]) == 2


def test_a12_and_exact_mwu():
    x, y = list(range(10, 20)), list(range(10))
    assert E.a12(x, y) == 1.0 and E.a12(y, x) == 0.0 and E.a12([1, 1], [1, 1]) == 0.5
    assert math.isclose(E.mann_whitney_exact(x, y), 2 / math.comb(20, 10))     # tach hoan toan: p_min hai phia
    assert E.mann_whitney_exact([3] * 10, [3] * 10) == 1.0                     # hoa hoan toan


def test_holm_step_down():
    h = E.holm({"a": 0.01, "b": 0.04, "c": 0.03})
    assert math.isclose(h["a"], 0.03) and math.isclose(h["c"], 0.06) and math.isclose(h["b"], 0.06)


def test_analyze_rule_two_of_three():
    rows = []
    for i in range(10):
        rows.append({"rate": 40, "counts": {"suricata": 5, "zeek": 3 + i % 2, "crs": 20 + i}})
        rows.append({"rate": 5, "counts": {"suricata": 5, "zeek": 0, "crs": i}})
    r = E.analyze(rows)
    assert r["sensors"]["suricata"]["pass"] is False                         # khong phan biet
    assert r["sensors"]["zeek"]["pass"] and r["sensors"]["crs"]["pass"]
    assert r["passed"] == 2 and r["EV6"] is True
