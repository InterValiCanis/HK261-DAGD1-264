"""TASK 41: dự báo khoá khớp mô hình ngưỡng; bộ chấm dự báo; kiểm hợp lệ."""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import t41_ev6 as T  # noqa: E402


def test_du_bao_khoa_khop_mo_hinh():
    r = T.predict()
    for s in T.THR:
        x = r["sid"][str(s)]
        assert x["mo_hinh_5"] == x["quan_sat_5"]                        # mô hình tái tạo đúng lần 5 req/s còn giữ
        assert (x["mo_hinh_5"], x["mo_hinh_40"]) == T.PRED[s]
    assert {int(k): v for k, v in r["khong_threshold_5"].items()} == {s: p[0] for s, p in T.PRED.items() if s not in T.THR}
    assert (sum(p[0] for p in T.PRED.values()), sum(p[1] for p in T.PRED.values())) == (188, 180)


def test_cham_du_bao():
    med = {s: {5: a, 40: b} for s, (a, b) in T.PRED.items()}
    j = T.judge(med)
    assert j.pop("chenh_tong") == 8 and all(j.values())
    med[1000003] = {5: 24, 40: 20}
    assert not T.judge(med)["P1_sid_khong_threshold_bang_nhau"]
    med = {s: {5: 5, 40: 5} for s in T.PRED}
    assert not T.judge(med)["P3_chieu_5_sid"] and not T.judge(med)["P4_chenh_tong_6_den_10"]


def test_hop_le():
    row = {"status": "ok", "restarts": {}, "oom_killed": [], "spent": 6333, "n_invocations": 65}
    man = {"rate_net": {"max_1s_sliding": 5}, "sniffer": {"kernel_drops": 0}, "clock_steps": []}
    assert all(T.validity(row, man, 5).values())
    assert not T.validity(row, {**man, "clock_steps": [1]}, 5)["no_clock_step"]
    assert not T.validity({**row, "spent": 6000}, man, 5)["same_requests"]


def test_kiem_may_ranh_khong_tu_khop():
    pat = re.search(r"'([^']+)'", T.BUSY).group(1)
    assert not re.search(pat, f"/bin/sh -c {T.BUSY}")
    for c in ("python3 scripts/run_queue.py queues/x.yaml", "python3 scripts/p7_run.py random_fill", "zstd -q -T1 -12"):
        assert re.search(pat, c)
