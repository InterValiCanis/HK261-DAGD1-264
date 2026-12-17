"""supp32r (_r4): so tung luot voi thi diem, TACH hai tieu chi nhu 32d: trung tuyet doi (chuoi, chi phi, so lan goi, recall, fact)
va recall khong doi (recall_main + recall_relaxed). Kem so voi luot lap truoc (_r3 cua supp32m). OFFLINE, bo sung sau pilot.
python scripts/supp32r_compare.py C:/lab-cache/kpiq_r4 -> exports/p7/supp32r_compare.json"""
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
import supp32m_summary as M  # noqa: E402
from supp32r_queue import PLAN, jobs  # noqa: E402

PILOT = ["D:/wt_pkg_home", "D:/wt_pkg_azure"]
MOVED = {"t04-s2": "azure4"}  # chuyen tron bien the 17/12 15:12 (azure2 ranh -> azure4), khai progress truoc khi chuyen
expect = {j["id"]: MOVED.get(v, m) for m, vs in PLAN.items() for v in vs for j in jobs(v)}
AMD = {"azure4"}  # khac cau hinh: thoi gian/CPU/RAM KHONG gop
rows = {}
for d in sorted(glob.glob(os.path.join(sys.argv[1], "*", "exports", "p7", "runs", "*", "*_r4"))):
    if not os.path.exists(os.path.join(d, "run.json")):
        continue
    q = d.replace("\\", "/").split("/")
    v, name, k = q[-2], q[-1][:-3], f"{q[-2]}/{q[-1]}"
    run, L = M.PS._j(os.path.join(d, "run.json")), None
    old = M.PS._find(PILOT, os.path.join("exports", "p7", "runs", v, name))
    r3 = next(iter(glob.glob(f"D:/lab-cache/kpiq/*/exports/p7/runs/{v}/{name}_r3")), None)
    L = M.PS._j(os.path.join(d, "policy_result.json"))
    df, d3 = M.compare(d, old), M.compare(d, r3)
    valid = run.get("status") == "ok" and not run.get("restarts") and not run.get("oom_killed") and bool(run.get("clean")) and bool(run.get("no_default_route")) \
        and bool(L.get("budget_ok")) and not (L.get("rate_observed") or {}).get("violations")
    o = M.PS._j(os.path.join(old, "policy_result.json"))
    rows[k] = {"machine": q[-6], "valid": valid, "diff_pilot": df, "diff_r3": d3, "recall_same": not {"recall_main", "recall_relaxed"} & set(df),
               "macro": [o["recall_main"]["macro"], L["recall_main"]["macro"]], "spent": [o["spent"], L["spent"]],
               "wall_s": L.get("wall_s"), "cpu_class": "AMD D4as_v4" if q[-6] in AMD else "Intel D4ds_v4"}
    assert expect.get(k) == rows[k]["machine"], k
res = {"label": "bổ sung sau pilot, SV duyệt 17/12", "expected": len(expect), "n": len(rows), "valid": sum(r["valid"] for r in rows.values()),
       "identical_to_pilot": sum(not r["diff_pilot"] for r in rows.values()), "recall_unchanged": sum(r["recall_same"] for r in rows.values()),
       "identical_to_r3": sum(not r["diff_r3"] for r in rows.values()), "absent": sorted(set(expect) - set(rows)), "moved": MOVED,
       "per_machine": {m: {"n": sum(r["machine"] == m for r in rows.values()), "cpu_class": "AMD D4as_v4" if m in AMD else "Intel D4ds_v4",
                           "wall_s_total": round(sum(r["wall_s"] or 0 for r in rows.values() if r["machine"] == m), 1)} for m in sorted({r["machine"] for r in rows.values()})},
       "runs": rows}
M.ST.write_json_atomic(os.path.join(ROOT, "exports", "p7", "supp32r_compare.json"), res)
print({k: x for k, x in res.items() if k not in ("runs", "absent")})
for k, r in rows.items():
    print(k, r["machine"], "hop le" if r["valid"] else "KHONG HOP LE", "TRUNG" if not r["diff_pilot"] else r["diff_pilot"], r["macro"], r["spent"])
