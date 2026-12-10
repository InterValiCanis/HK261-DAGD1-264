"""P7: 20 bien the x 2 lan lap x (4 chinh sach co dinh x 1 + 8 chinh sach doc ngan sach x 4 muc B) = 1 440 run;
run khong co Suricata (mode ceiling) duoc cong ~30 s khoi dong Suricata."""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts")]
import p4_report as R  # noqa: E402
from reconf.lib import library as L  # noqa: E402


def _row(tmp_path, name, mode, sur):
    d = tmp_path / name
    d.mkdir()
    log = [{"i": i, "decision": "ok", "c_max": 100, "actual": 100, "wall_s": 10.0} for i in range(400)]
    (d / "lib_log.jsonl").write_text("\n".join(json.dumps(x) for x in log))
    t, s = name.split("-s")
    return {"template": t, "seed": int(s), "mode": mode, "sensors": {"suricata": sur}, "startup_s": 20.0,
            "teardown_s": 10.0, "export_dir": str(d), "library": {"rate_limit": L.RATE_LIMIT, "wall_s": 4000,
                                                                   "C_lib_actual": 40000}}


def test_p7_1440_runs_and_suricata_boot(tmp_path):
    rows = [_row(tmp_path, "t01-s1", "ceiling", False), _row(tmp_path, "t04-s1", "full", True)]
    grid = [1000, 2500, 5000, 10000]
    p = R.p7_estimate(rows, grid, canaries=["t01-s1", "t04-s1"])
    assert p["runs"] == 20 * 2 * (4 * 1 + 8 * 4) == 1440
    assert p["per_canary"]["t01-s1"]["suricata_added_s"] == 30
    assert p["per_canary"]["t04-s1"]["suricata_added_s"] == 0
    # run o B: boot 20 + on dinh 30 + don 10 (+30 Suricata cho ceiling) + 10 s x so action vua B
    r = {b: [60 + 30 + 10 * (b // 100), 60 + 10 * (b // 100)] for b in grid}
    mean = {b: sum(v) / 2 for b, v in r.items()}
    exp = 40 * (4 * mean[10000] + 8 * sum(mean.values()))
    assert p["total_s"] == round(exp)
