"""Do toc do phia mang: hieu chinh buoc nhay dong ho (CACH 2) + khu trung SYN theo ISN (reconf.lib.ratecheck).

Tai hien OFFLINE loi da thay o kiem thanh phan 11/12/2026: dong ho thuc may ao Docker Desktop lui ~1.7 s giua 2 mau
'# clk' -> dau thoi gian kernel bi don (mx 87/57 > 41) du worker <= 41/s; cong nguon dung lai sau ~9 s bi gop nhu SYN
phat lai (394 != 400).
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts")]

from reconf.lib import ratecheck as RC, storage as ST  # noqa: E402

BASE = 1796926670.0
MONO0 = 80680.0


def _log(step_at_mono=None, step_s=-1.7, n=400, gap=0.02501, clk=0.1, t0=0.3, isn=True):
    """Goi SYN cach deu `gap` (theo mono; 25.01 ms: khong dat dung mep cua so 1 s) + mau clk moi `clk` s; dong ho thuc
    lui `step_s` tai mono step_at_mono."""
    ev = [(MONO0 + t0 + i * gap, "S", i) for i in range(n)]
    span = t0 + n * gap + 0.5
    ev += [(MONO0 + k * clk, "C", None) for k in range(int(span / clk) + 1)]
    lines = ["# iface br-x", "# ts kernel"]
    for m, kind, i in sorted(ev, key=lambda e: (e[0], e[1] != "C")):
        wall = BASE + (m - MONO0) + (step_s if step_at_mono is not None and m >= step_at_mono else 0.0)
        if kind == "C":
            lines.append(f"# clk {wall:.6f} {m:.6f}")
        else:
            lines.append(f"S 10.98.5.10 80 {40000 + i} {wall:.6f}" + (f" {1000 + i * 7919}" if isn else ""))
    return lines


def _method1(lines):
    """CACH 1 (sai): luon lay offset cua mau clk TRUOC goi."""
    off0, off, ts = None, None, []
    for x in lines:
        f = x.split()
        if x.startswith("# clk"):
            o = float(f[2]) - float(f[3])
            off0 = o if off0 is None else off0
            off = o
        elif f and f[0] == "S":
            ts.append(float(f[4]) - ((off - off0) if off is not None else 0.0))
    return RC._win(ts)


def test_no_step_is_40_and_valid():
    lines = _log()
    assert RC.max_1s(lines) == 40 and RC.clock_steps(lines) == [] and len(RC.parse(lines)["S"]) == 400


def test_step_between_clk_samples_method2_is_40_method1_systematically_above_41():
    worse = 0
    for frac in (0.05, 0.2, 0.35, 0.5, 0.65, 0.8, 0.95):      # vi tri buoc nhay giua 2 mau clk (100 ms)
        step = MONO0 + 5.0 + frac * 0.1
        lines = _log(step_at_mono=step)
        raw = RC._win([float(x.split()[4]) for x in lines if x.startswith("S ")])
        assert raw > 41                                       # dau thoi gian kernel tho: cum ao
        assert RC.max_1s(lines) == 40, frac                   # CACH 2: dung
        assert len(RC.parse(lines)["S"]) == 400
        st = RC.clock_steps(lines)
        assert len(st) == 1 and abs(st[0]["step_ms"] + 1700) < 1
        m1 = _method1(lines)
        nxt = MONO0 + 5.1                                      # mau clk ke tiep sau buoc nhay
        k = sum(1 for i in range(400) if step <= MONO0 + 0.3 + i * 0.02501 < nxt)   # goi giua buoc va mau ke tiep
        assert m1 >= 40 + k - 1                                # moi goi nhu vay bi dich 1.7 s vao cua so khac
        if k >= 2:
            assert m1 > 41, (frac, k, m1)
            worse += 1
    assert worse >= 4                                          # CACH 1 sai co he thong (>= 2 goi giua buoc va mau)


def test_isn_dedup_port_reuse_counted_retransmit_not():
    base = ["# ts kernel"]
    reuse = base + [f"S 10.98.5.10 80 43328 {BASE + 0.0:.6f} 111", f"S 10.98.5.10 80 43328 {BASE + 9.2:.6f} 222"]
    assert len(RC.parse(reuse)["S"]) == 2                     # cong nguon dung lai, ISN khac -> 2 ket noi
    retx = base + [f"S 10.98.5.10 80 43328 {BASE + 0.0:.6f} 111", f"S 10.98.5.10 80 43328 {BASE + 1.0:.6f} 111"]
    assert len(RC.parse(retx)["S"]) == 1                      # SYN phat lai (cung ISN) -> 1


def test_legacy_lines_without_isn_use_3s_window():
    base = ["# ts kernel"]
    reuse = base + [f"S 10.98.5.10 80 43328 {BASE:.6f}", f"S 10.98.5.10 80 43328 {BASE + 9.2:.6f}"]
    assert len(RC.parse(reuse)["S"]) == 2
    retx = base + [f"S 10.98.5.10 80 43328 {BASE:.6f}", f"S 10.98.5.10 80 43328 {BASE + 1.0:.6f}",
                   f"S 10.98.5.10 80 43328 {BASE + 3.0:.6f}"]
    assert len(RC.parse(retx)["S"]) == 1
    assert len(RC.parse(_log(isn=False))["S"]) == 400


def test_run_manifest_fields_clock_steps_and_footprint_validity(tmp_path):
    p = tmp_path / "ev.log"
    p.write_text("\n".join(_log(step_at_mono=MONO0 + 5.03)) + "\n", encoding="utf-8")
    r = ST.sniffer_rate(str(p))
    assert r["max_1s_sliding"] == 40 and r["clock_corrected"] is True
    assert len(r["clock_steps"]) == 1 and r["footprint_valid"] is False
    p.write_text("\n".join(_log()) + "\n", encoding="utf-8")
    r = ST.sniffer_rate(str(p))
    assert r["clock_steps"] == [] and r["footprint_valid"] is True


def test_report_marks_footprint_invalid(tmp_path):
    import p4_report as PR
    d = tmp_path / "t01-s1"
    d.mkdir()
    (d / "run_manifest.json").write_text(json.dumps({"clock_steps": [{"wall": 1, "mono": 2, "step_ms": -1700.0}]}))
    (tmp_path / "t02-s1").mkdir()
    (tmp_path / "t02-s1" / "run_manifest.json").write_text(json.dumps({"clock_steps": []}))
    md = "\n".join(PR.footprint_validity_md(str(tmp_path)))
    assert "| t01-s1 | 1 | -1700.0 | KHONG HOP LE" in md and "| t02-s1 | 0 |  | hop le |" in md
