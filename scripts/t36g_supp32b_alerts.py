"""TASK 36(g) — phân tích sau phản biện (đã xem dữ liệu). Cảnh báo Suricata (range vs ET/GPL) và Zeek notice cho 24 run
32b (fixed_low/default/aggressive x 8 biến thể), từ archive log IDS thô, BỘ ĐẾM CHUNG với pilot
(p7_pilot_summary.score_run: alert_role == attacker, sid_group; cắt theo B bằng prefix_cuts / prefix_k).

Chuẩn bị (log thô từ D:/lab-cache/archive/supp32b_builds_<máy>_20261214.tar.zst, sha256 theo
exports/archive_manifest_supp32b_<máy>.json):
    zstd -dc <archive> | tar -x -C D:/t36g/<máy>/build --wildcards '*/suricata/logs/*' '*/zeek/logs/*'
    python scripts/t36g_supp32b_alerts.py --src D:/wt_s32b_azure --src D:/wt_s32b_azure2 --src D:/wt_s32b_azure3 \
        --sensor-root D:/t36g/azure --sensor-root D:/t36g/azure2 --sensor-root D:/t36g/azure3
        -> exports/p7/supp32b_alerts.{md,json}
"""
import argparse
import glob
import hashlib
import json
import os
import statistics as S
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import p7_pilot_summary as PS  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

LABEL = "phân tích sau phản biện (đã xem dữ liệu) — TASK 36(g)"
PROFILES = ["fixed_low", "fixed_default", "fixed_aggressive"]
SERIES = ["suricata", "suricata_range", "suricata_etgpl", "zeek"]
ARCH = "D:/lab-cache/archive"


def stat(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None
    q = S.quantiles(xs, n=4, method="inclusive") if len(xs) > 1 else [xs[0]] * 3
    return {"n": len(xs), "median": S.median(xs), "q1": q[0], "q3": q[2], "min": min(xs), "max": max(xs)}


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", action="append", required=True)
    ap.add_argument("--sensor-root", action="append", required=True)
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p7", "supp32b_alerts"))
    a = ap.parse_args(argv)
    gtc = {}
    for v in PS.VARIANTS:
        tid, seed = v.split("-s")
        m = PS.gen.resolve(tid, int(seed))
        gt3, _ = PS.D21.load_v3(a.v3, v)
        assert PS.gen.manifest_hash(m) == gt3["manifest_sha256"], v
        gtc[v] = PS.D21.scorer_gt(gt3, m)
    runs = {}
    for src in a.src:
        for d in sorted(glob.glob(os.path.join(src, "exports", "p7", "runs", "*", "fixed_*"))):
            v, pol = os.path.basename(os.path.dirname(d)), os.path.basename(d)
            if pol not in PROFILES:
                continue
            x = PS.score_run(d, v, gtc, a.src, a.sensor_root)
            su, ze = x["sensors"]["suricata"], x["sensors"]["zeek"]
            cuts = x.get("alert_cuts") or {}
            row = {"machine": os.path.basename(src).replace("wt_s32b_", ""), "macro": x["macro"], "spent": x["spent"],
                   "suricata_total": (su or {}).get("total"), "by_group": (su or {}).get("by_group"),
                   "check_run_json": (su or {}).get("check_run_json"), "zeek_total": (ze or {}).get("total"),
                   "zeek_by_rule": (ze or {}).get("by_rule"), "conns": (x.get("bytes") or {}).get("conns"),
                   "cuts_mismatch": cuts.get("mismatch"), "cuts_na": cuts.get("na"), "at_B": {}}
            for B in PS.B_GRID:
                c = cuts.get(str(B)) or {}
                row["at_B"][str(B)] = {"spent": c.get("spent"), "full_run": c.get("full_run", False),
                                       **{s: (c.get(s) or {}).get("point") for s in SERIES},
                                       "na": {s: (c.get(s) or {}).get("na") for s in SERIES if (c.get(s) or {}).get("na")}}
            runs[f"{v}/{pol}"] = row
            print(v, pol, row["suricata_total"], row["by_group"], "zeek", row["zeek_total"], "mm", row["cuts_mismatch"],
                  flush=True)
    agg = {}
    for p in PROFILES:
        rs = [r for k, r in runs.items() if k.endswith("/" + p)]
        agg[p] = {str(B): {s: stat([r["at_B"][str(B)][s] for r in rs]) for s in SERIES}
                  | {"n_na": {s: sum(1 for r in rs if r["at_B"][str(B)][s] is None) for s in SERIES}}
                  for B in PS.B_GRID}
    arch = {m: {"path": f"{ARCH}/supp32b_builds_{m}_20261214.tar.zst",
                "sha256": sha(f"{ARCH}/supp32b_builds_{m}_20261214.tar.zst")} for m in ("azure", "azure2", "azure3")}
    res = {"label": LABEL, "archives": arch, "n_runs": len(runs),
           "check_total_eq_run_json": sum(1 for r in runs.values() if r["suricata_total"] == r["check_run_json"]),
           "aggregate": agg, "per_run": runs}
    ST.write_json_atomic(a.out + ".json", res)
    ST.write_text_atomic(a.out + ".md", render(res))


def _s(x):
    return "NA" if not x else f"{x['median']:g} [{x['q1']:g}–{x['q3']:g}]"


def render(r):
    L = ["# TASK 36(g) — cảnh báo Suricata/Zeek của 24 run 32b (bộ đếm chung pilot)", "", f"> {r['label']}", "",
         f"Run: {r['n_runs']}; tổng Suricata khớp `sensor_alerts_policy` của run: {r['check_total_eq_run_json']}/{r['n_runs']}. "
         "Giá trị: trung vị [Q1–Q3] theo 8 biến thể; tại B = cắt tiền tố theo luật Gateway (prefix_k), như pilot.", "",
         "| profile | B | Suricata tổng | RANGE | ET/GPL | Zeek notice | NA (tổng/range/etgpl/zeek) |", "|---|---|---|---|---|---|---|"]
    for p, d in r["aggregate"].items():
        for B, x in d.items():
            na = x["n_na"]
            L.append(f"| {p} | {B} | {_s(x['suricata'])} | {_s(x['suricata_range'])} | {_s(x['suricata_etgpl'])} | "
                     f"{_s(x['zeek'])} | {na['suricata']}/{na['suricata_range']}/{na['suricata_etgpl']}/{na['zeek']} |")
    L += ["", "Archive (sha256):", ""] + [f"- {m}: `{x['path']}` {x['sha256']}" for m, x in r["archives"].items()]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    main()
