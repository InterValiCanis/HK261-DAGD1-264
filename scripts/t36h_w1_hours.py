"""TASK 36(h) — phân tích sau phản biện (đã xem dữ liệu). Ước lượng giờ máy W1 = 40 biến thể x (4 run tiền tố + 8 chính
sách fill x 4 B) = 1440 run, từ thời gian THẬT (run_inventory: start -> end, gồm dựng lab + oracle + chính sách + hạ).

    python scripts/t36h_w1_hours.py [--inv <run_inventory.jsonl> ...] -> exports/p7/w1_hours.{md,json}
Mặc định: pilot (D:/wt_pkg_home, D:/wt_pkg_azure; 288 run = đúng cấu trúc 36 run/biến thể của W1), 32b (3 VM) và
32c/32d máy nhà đang chạy (D:/wt_s32cd_home, chỉ để đối chiếu thời gian B=1000 có --measure).
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import statistics as S
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from reconf.lib import storage as ST  # noqa: E402

LABEL = "phân tích sau phản biện (đã xem dữ liệu) — TASK 36(h)"
PILOT = {"may-nha": "D:/wt_pkg_home/exports/p7/runs/run_inventory.jsonl",
         "azure": "D:/wt_pkg_azure/exports/p7/runs/run_inventory.jsonl"}
EXTRA = sorted(glob.glob("D:/wt_s32b_*/exports/p7/runs/run_inventory.jsonl")) + \
    sorted(glob.glob("D:/wt_s32cd_home/exports/p7/runs/run_inventory.jsonl"))
N_VAR, RUNS_PER_VAR = 40, 4 + 8 * 4


def inv(p):
    st, out = {}, []
    for ln in open(p, encoding="utf-8"):
        x = json.loads(ln)
        if x["event"] == "start":
            st[x["run_id"]] = x
        elif x["event"] == "end" and x["run_id"] in st:
            s = st.pop(x["run_id"])
            t0, t1 = datetime.datetime.fromisoformat(s["at"]), datetime.datetime.fromisoformat(x["at"])
            out.append({"v": s["variant"], "pol": s["policy"].replace("policy:", ""), "B": s["B"], "ok": x["status"] == "ok",
                        "min": (t1 - t0).total_seconds() / 60, "t0": t0, "t1": t1})
    return out


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p7", "w1_hours"))
    a = ap.parse_args(argv)
    P, wall = [], {}
    for m, p in PILOT.items():
        R = inv(p)
        P += R
        run_h = sum(r["min"] for r in R) / 60
        wall[m] = {"runs": len(R), "run_h": round(run_h, 2),
                   "wall_h": round((max(r["t1"] for r in R) - min(r["t0"] for r in R)).total_seconds() / 3600, 2)}
        wall[m]["overhead_factor"] = round(wall[m]["wall_h"] / run_h, 3)
    assert len(P) == 288, len(P)
    per_var = defaultdict(float)
    for r in P:
        per_var[r["v"]] += r["min"] / 60
    t03 = [per_var[v] for v in per_var if v.startswith("t03")]
    other = [per_var[v] for v in per_var if not v.startswith("t03")]
    worst_v = max(per_var.values())
    ovh = max(w["overhead_factor"] for w in wall.values())
    mean_v = S.mean(per_var.values())
    scen = {
        "co_so": {"desc": "40 biến thể cùng phân bố như 8 biến thể dev (1/4 kiểu t03, có 429)", "per_var_h": mean_v,
                  "run_h": N_VAR * mean_v},
        "xau_429_1_4": {"desc": "1/4 biến thể có 429 như t03-s2 (biến thể chậm nhất pilot), còn lại như trung bình "
                                "biến thể không-t03", "run_h": N_VAR * 0.25 * worst_v + N_VAR * 0.75 * S.mean(other)},
        "rat_xau_429_1_2": {"desc": "1/2 biến thể có 429 như t03-s2", "run_h": N_VAR * 0.5 * worst_v + N_VAR * 0.5 * S.mean(other)},
    }
    for s in scen.values():
        s["machine_h"] = round(s["run_h"] * ovh, 1)
        s["run_h"] = round(s["run_h"], 1)
        s["wall_h"] = {str(k): round(s["machine_h"] / k, 1) for k in (3, 4)}
        s["wall_days"] = {str(k): round(s["machine_h"] / k / 24, 2) for k in (3, 4)}
        s.pop("per_var_h", None)
    by_topo = {}
    for t in ("t01", "t02", "t03", "t04"):
        xs = sorted(r["min"] for r in P if r["v"].startswith(t))
        by_topo[t] = {"n": len(xs), "mean_min": round(S.mean(xs), 1), "p90_min": round(xs[int(0.9 * len(xs))], 1),
                      "max_min": round(xs[-1], 1)}
    slow = sorted(({"min": round(r["min"], 1), "v": r["v"], "pol": r["pol"], "B": r["B"]} for r in P),
                  key=lambda x: -x["min"])[:6]
    extra = {}
    for p in EXTRA:
        R = inv(p)
        k = p.split("/exports")[0].replace("D:/", "")
        extra[k] = {"runs": len(R), "run_h": round(sum(r["min"] for r in R) / 60, 2),
                    "median_min": round(S.median(r["min"] for r in R), 1) if R else None}
    res = {"label": LABEL, "W1": {"variants": N_VAR, "runs_per_variant": RUNS_PER_VAR, "runs": N_VAR * RUNS_PER_VAR},
           "inputs": {m: {"path": p, "sha256": sha(p)} for m, p in PILOT.items()},
           "pilot": {"per_machine": wall, "per_variant_h": {k: round(v, 2) for k, v in sorted(per_var.items())},
                     "mean_variant_h": round(mean_v, 2), "t03_mean_h": round(S.mean(t03), 2),
                     "other_mean_h": round(S.mean(other), 2), "by_topology": by_topo, "slowest_runs": slow,
                     "overhead_factor_used": ovh},
           "scenarios": scen, "reference_other_rounds": extra,
           "assumptions": ["một khe/máy, chạy tuần tự như pilot; thời gian run = start->end trong run_inventory",
                           "hệ số phụ trội = wall/tổng thời gian run lớn nhất giữa 2 máy pilot (gồm nghỉ giữa run)",
                           "không tính hiệu chuẩn, đóng gói log, sự cố VM (pilot Azure có lần VM tự tắt ở EV6)",
                           "32c/32d chạy --measure nên chậm hơn W1; chỉ dùng đối chiếu"]}
    ST.write_json_atomic(a.out + ".json", res)
    ST.write_text_atomic(a.out + ".md", render(res))
    print(json.dumps(scen, ensure_ascii=False, indent=1))


def render(r):
    p = r["pilot"]
    L = ["# TASK 36(h) — ước lượng giờ máy W1", "", f"> {r['label']}", "",
         f"W1 = {r['W1']['variants']} biến thể × {r['W1']['runs_per_variant']} run = {r['W1']['runs']} run "
         "(cùng cấu trúc 36 run/biến thể như pilot 288 run).", "",
         "## Thời gian thật của pilot", "", "| máy | run | tổng thời gian run (h) | wall (h) | hệ số |", "|---|---|---|---|---|"]
    for m, w in p["per_machine"].items():
        L.append(f"| {m} | {w['runs']} | {w['run_h']} | {w['wall_h']} | {w['overhead_factor']} |")
    L += ["", "Giờ/biến thể: " + ", ".join(f"{k} {v}" for k, v in p["per_variant_h"].items()) +
          f" (trung bình {p['mean_variant_h']}; t03 {p['t03_mean_h']}; khác {p['other_mean_h']}).", "",
          "| topology | run | trung bình (phút) | p90 | max |", "|---|---|---|---|---|"]
    for t, x in p["by_topology"].items():
        L.append(f"| {t} | {x['n']} | {x['mean_min']} | {x['p90_min']} | {x['max_min']} |")
    L += ["", "Run chậm nhất: " + "; ".join(f"{x['v']} {x['pol']} B={x['B']} {x['min']} phút" for x in p["slowest_runs"]), "",
          "## Kịch bản", "", "| kịch bản | giờ run | giờ máy (× hệ số) | wall 3 máy (h / ngày) | wall 4 máy (h / ngày) |",
          "|---|---|---|---|---|"]
    for k, s in r["scenarios"].items():
        L.append(f"| {k}: {s['desc']} | {s['run_h']} | {s['machine_h']} | {s['wall_h']['3']} / {s['wall_days']['3']} | "
                 f"{s['wall_h']['4']} / {s['wall_days']['4']} |")
    L += ["", "Đối chiếu vòng khác: " + "; ".join(f"{k}: {x['runs']} run, {x['run_h']} h, trung vị {x['median_min']} phút"
                                                 for k, x in r["reference_other_rounds"].items()), "", "Giả định:", ""]
    L += [f"- {x}" for x in r["assumptions"]]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    main()
