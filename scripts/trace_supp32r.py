"""Truy vet phan mo rong: 152 luot supp32r (_r4), dung tieu chi danh muc (t37_trace.status: MOI log tho khai trong
run_manifest con ban khop sha256 trong kho luu tru). Loai trung ma luot voi 846 (exports/kpi/trace_t37.json) va voi 452
(exports/p7/review_gvhd_1612.json). Bao rieng, KHONG cong vao 846. Chi doc; bo sung sau pilot.
python scripts/trace_supp32r.py C:/lab-cache/kpiq_r4 -> exports/p7/trace_supp32r.json"""
import glob
import json
import os
import re
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
import t37_trace as TR  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

KEY = re.compile(r"/([^/]+)/exports/p7/runs/([^/]+)/([^/]+_r4)/run_manifest\.json$")


def main(src):
    have = TR.archive_hashes()
    old = json.load(open(os.path.join(ROOT, "exports", "kpi", "trace_t37.json"), encoding="utf-8"))
    k846 = {k for e in old for k in e["runs"] if "/" in k}
    ext = json.load(open(os.path.join(ROOT, "exports", "p7", "review_gvhd_1612.json"), encoding="utf-8"))["trace_extension"]["levels"]
    k452 = {k for lv in ext.values() for k in lv["runs"]}
    rows, dup = {}, []
    for p in sorted(glob.glob(f"{src}/*/exports/p7/runs/*/*_r4/run_manifest.json")):
        m = KEY.search(p.replace("\\", "/"))
        k = f"{m[2]}/{m[3]}"
        if k in rows:
            dup.append(k)
            continue
        man = json.load(open(p, encoding="utf-8"))
        ok, n, miss = TR.status(man, have)
        rows[k] = {"machine": m[1], "ok": ok, "n_raw": n, "missing": miss,
                   "where": sorted({have[h] for h in TR.raw_files(man).values() if h in have})}
    res = {"label": "phần mở rộng sau mốc chốt, bổ sung sau pilot; báo riêng, KHÔNG cộng vào 846",
           "n": len(rows), "n_ok": sum(r["ok"] for r in rows.values()), "n_missing": sum(not r["ok"] for r in rows.values()),
           "n_raw_files": sum(r["n_raw"] for r in rows.values()), "by_machine": dict(Counter(r["machine"] for r in rows.values())),
           "overlap_with_846": sorted(set(rows) & k846), "overlap_with_452": sorted(set(rows) & k452),
           "n_846_keys": len(k846), "n_452_keys": len(k452), "duplicate_in_source": dup,
           "archives": dict(Counter(a for r in rows.values() for a in r["where"])), "runs": rows}
    ST.write_json_atomic(os.path.join(ROOT, "exports", "p7", "trace_supp32r.json"), res)
    print({k: v for k, v in res.items() if k != "runs"})
    for k, r in rows.items():
        if not r["ok"]:
            print("THIEU", k, r["machine"], r["n_raw"], r["missing"][:3])


if __name__ == "__main__":
    main(sys.argv[1])
