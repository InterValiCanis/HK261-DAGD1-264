"""TASK 32b: tóm tắt 3 profile cường độ cố định (fixed_low/default/aggressive) × 8 biến thể dev, B = 10000 rồi cắt theo
luật Gateway (prefix_k: spent_trước + c_max <= B) — OFFLINE trên nhánh results/*-supp32b-20261214.

    python scripts/p32b_summary.py --src D:/wt_s32b_azure --src D:/wt_s32b_azure2 --src D:/wt_s32b_azure3
        -> exports/p7/supp32b_summary.{md,json}

Bộ chấm, GT v3, cắt tiền tố: DÙNG CHUNG scripts/p7_pilot_summary.py (score_run, at_budget, verified_at). So sánh với pilot:
exports/p7/pilot_summary.json (aggregate, cùng thống kê). Đo bổ sung 32e: docker_stats.jsonl (CPU attacker, RAM đỉnh), audit
CRS (bản ghi JSON 'transaction' trong log container WAF, is_interrupted = bị chặn). Cảnh báo Suricata/Zeek: log IDS thô còn ở
VM -> NA ở đây (chưa kéo về).
"""
import argparse
import glob
import json
import os
import re
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import p7_pilot_summary as PS  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

PROFILES = ["fixed_low", "fixed_default", "fixed_aggressive"]
PILOT_CMP = ["passive_only", "workflow_reproduced", "best_fixed_dev", "fixed_all", "greedy_static", "random_fill"]
UNIT = {"B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "kB": 1000, "MB": 10 ** 6, "GB": 10 ** 9}


def _mib(s):
    m = re.match(r"([\d.]+)\s*([A-Za-z]+)", s or "")
    return float(m.group(1)) * UNIT.get(m.group(2), 1) / (1 << 20) if m else None


def measure(d):
    cpu, ram = [], []
    p = os.path.join(d, "docker_stats.jsonl")
    if os.path.exists(p):
        for ln in open(p, encoding="utf-8"):
            r = json.loads(ln)
            if r.get("name") == "v2_attacker":
                cpu.append(float(str(r.get("cpu", "0")).rstrip("%") or 0))
                ram.append(_mib(str(r.get("mem", "")).split("/")[0]))
    tx = blk = 0
    files = glob.glob(os.path.join(d, "waf_audit_*.log"))
    for f in files:
        for ln in open(f, encoding="utf-8", errors="replace"):
            if ln.startswith('{"transaction"'):
                tx += 1
                blk += '"is_interrupted":true' in ln
    return {"attacker_cpu_mean_pct": round(statistics.fmean(cpu), 1) if cpu else None,
            "attacker_ram_max_mib": round(max(x for x in ram if x is not None), 1) if ram else None,
            "crs_tx": tx if files else None, "crs_blocked": blk if files else None, "samples": len(cpu)}


def med(vals):
    v = sorted(x for x in vals if x is not None)
    if not v:
        return None
    q = statistics.quantiles(v, n=4, method="inclusive") if len(v) > 1 else [v[0]] * 3
    return {"n": len(v), "median": round(statistics.median(v), 4), "q1": round(q[0], 4), "q3": round(q[2], 4)}


def fmt(s, nd=3):
    if not s:
        return "NA"
    f = lambda x: f"{x:.{nd}f}".replace(".", ",")  # noqa: E731
    return f"{f(s['median'])} [{f(s['q1'])}–{f(s['q3'])}]"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", action="append", required=True)
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--pilot", default=os.path.join(ROOT, "exports", "p7", "pilot_summary.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p7"))
    a = ap.parse_args(argv)
    gtc = {}
    for v in PS.VARIANTS:
        tid, seed = v.split("-s")
        m = PS.gen.resolve(tid, int(seed))
        gt3, _ = PS.D21.load_v3(a.v3, v)
        assert PS.gen.manifest_hash(m) == gt3["manifest_sha256"], v
        gtc[v] = PS.D21.scorer_gt(gt3, m)
    runs, machine = {}, {}
    for src in a.src:
        for d in sorted(glob.glob(os.path.join(src, "exports", "p7", "runs", "*", "fixed_*"))):
            v, pol = os.path.basename(os.path.dirname(d)), os.path.basename(d)
            if pol not in PROFILES:
                continue
            assert (v, pol) not in runs, f"trùng {v}/{pol}"
            x = PS.score_run(d, v, gtc, a.src, [])
            x["measure"] = measure(d)
            runs[(v, pol)] = x
            machine[v] = os.path.basename(src).replace("wt_s32b_", "")
            print(v, pol, x["macro"], x["spent"], flush=True)
    missing = [f"{v}/{p}" for v in PS.VARIANTS for p in PROFILES if (v, p) not in runs]
    agg = {}
    for p in PROFILES:
        rs = [runs[(v, p)] for v in PS.VARIANTS if (v, p) in runs]
        agg[p] = {str(B): {"macro": med([PS.at_budget(x, B)[0] for x in rs]),
                           "spent": med([PS.at_budget(x, B)[1] for x in rs]),
                           "verified": med([PS.verified_at(x, B) for x in rs])} for B in PS.B_GRID}
        agg[p]["full"] = {"spent": med([x["spent"] for x in rs]), "wall_s": med([x["wall_s"] for x in rs]),
                          "valid": sum(1 for x in rs if x.get("valid")), "n": len(rs),
                          "cpu": med([x["measure"]["attacker_cpu_mean_pct"] for x in rs]),
                          "ram": med([x["measure"]["attacker_ram_max_mib"] for x in rs]),
                          "crs_tx": med([x["measure"]["crs_tx"] for x in rs]),
                          "crs_blocked": med([x["measure"]["crs_blocked"] for x in rs])}
    pilot = json.load(open(a.pilot, encoding="utf-8"))["aggregate"]
    per_run = {f"{v}/{p}": {"machine": machine.get(v), "macro_full": x["macro"], "spent": x["spent"],
                            "wall_s": x["wall_s"], "valid": x.get("valid"), "verified": x["verified"],
                            "at_B": {str(B): PS.at_budget(x, B)[:2] for B in PS.B_GRID}, "measure": x["measure"],
                            "per_type": x["per_type"]} for (v, p), x in sorted(runs.items())}
    res = {"missing": missing, "aggregate": agg, "per_run": per_run,
           "pilot_cmp": {p: {str(B): (pilot.get(p, {}).get(str(B)) or {}).get("macro") for B in PS.B_GRID}
                         for p in PILOT_CMP}}
    os.makedirs(a.out, exist_ok=True)
    ST.write_json_atomic(os.path.join(a.out, "supp32b_summary.json"), res)
    L = ["# TASK 32b — 3 profile cường độ cố định (bổ sung sau pilot, SV duyệt 14/12 08:49)", "",
         "24 run = 3 profile × 8 biến thể dev, chạy 1 lần ở B = 10000 rồi cắt theo luật Gateway (spent_trước + c_max ≤ B), "
         "như chính sách tiền tố của pilot. supp32-prep `9f651de` (thư viện 6f995179 = pilot), `--measure`. Máy: azure "
         "(t01-s2, t02-s1, t03-s1, t04-s2), azure2 (t01-s1, t03-s2), azure3 (t02-s2, t04-s1). Chấm: GT v3, bộ chấm chung. "
         "fixed_low = 5 đơn vị/s (sai lệch đã khai so với 30/phút của v1).", "",
         f"Thiếu: {len(missing)} · hợp lệ: " + ", ".join(f"{p} {agg[p]['full']['valid']}/{agg[p]['full']['n']}"
                                                         for p in PROFILES), "",
         "## Recall macro tại B — trung vị [IQR] qua 8 biến thể (pilot: cùng thống kê, exports/p7/pilot_summary.json)", "",
         "| chính sách | B=1000 | B=2500 | B=5000 | B=10000 |", "|---|---|---|---|---|"]
    for p in PROFILES:
        L.append(f"| **{p}** | " + " | ".join(fmt(agg[p][str(B)]["macro"]) for B in PS.B_GRID) + " |")
    for p in PILOT_CMP:
        L.append(f"| {p} (pilot) | " + " | ".join(fmt(res["pilot_cmp"][p][str(B)]) for B in PS.B_GRID) + " |")
    L += ["", "## Chi phí thực tại B và mục GT xác minh duy nhất (32h) — trung vị [IQR]", "",
          "| profile | spent B=1000 | B=2500 | B=5000 | B=10000 | verified B=1000 | B=10000 |", "|---|---|---|---|---|---|---|"]
    for p in PROFILES:
        g = agg[p]
        L.append(f"| {p} | " + " | ".join(fmt(g[str(B)]["spent"], 0) for B in PS.B_GRID) + " | "
                 + fmt(g["1000"]["verified"], 0) + " | " + fmt(g["10000"]["verified"], 0) + " |")
    L += ["", "## Đo bổ sung (32e) — cả run, trung vị [IQR]", "",
          "| profile | chi phí cả run | thời gian (s) | CPU attacker TB (%) | RAM attacker đỉnh (MiB) | CRS giao dịch audit | CRS chặn |",
          "|---|---|---|---|---|---|---|"]
    for p in PROFILES:
        f_ = agg[p]["full"]
        L.append(f"| {p} | {fmt(f_['spent'], 0)} | {fmt(f_['wall_s'], 0)} | {fmt(f_['cpu'], 1)} | {fmt(f_['ram'], 1)} | "
                 f"{fmt(f_['crs_tx'], 0)} | {fmt(f_['crs_blocked'], 0)} |")
    L += ["", "CRS: chỉ biến thể có WAF ModSecurity/CRS (n ghi trong json). Cảnh báo Suricata/Zeek: NA (log IDS thô ở VM).", "",
          "## Từng run", "", "| run | máy | macro cả run | chi phí | thời gian (s) | verified |", "|---|---|---|---|---|---|"]
    for k, x in per_run.items():
        L.append(f"| {k} | {x['machine']} | {x['macro_full']} | {x['spent']} | {round(x['wall_s'])} | {x['verified']} |")
    with open(os.path.join(a.out, "supp32b_summary.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(L) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
