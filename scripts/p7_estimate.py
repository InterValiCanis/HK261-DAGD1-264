"""Uoc luong gio may cho hang doi pilot P7 (shard_jobs pilot --policies p7) tu so do VONG 1.

    python scripts/p7_estimate.py --src D:/round1_src --states s1.json s2.json ... [--plan pilot]
    -> exports/p7/pilot_estimate.{json,md}

Mo hinh (bao thu, khong phai so do):
  job = chi phi co dinh (dung lab + oracle GT + ha lab) + thoi gian chinh sach;
  chi phi co dinh = (wall job vong 1 - wall thu vien) tu <may>.state.json: trung vi (uoc luong) va max (can tren);
  thoi gian chinh sach = (wall thu vien / C_lib thuc) cua bien the x min(B, C_lib)  (fill tieu gan het B; tien to
  chay o B_MAX nen tinh nhu B_MAX - passive_only thuc te re hon nhieu).
"""
import argparse
import json
import os
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts"), os.path.join(ROOT, "range", "gen")]
import shard_jobs as SJ  # noqa: E402
from p7_policy_tables import B_GRID  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

B_MAX = max(B_GRID)


def overheads(states, lib_wall):
    """[(job wall - lib wall)] cho moi job 'lib' co wall o ca hai nguon."""
    out = []
    for s in states:
        for jid, x in s["jobs"].items():
            v = jid.split("/")[0]
            if x.get("wall_s") and v in lib_wall:
                out.append(round(x["wall_s"] - lib_wall[v], 1))
    return out


def job_seconds(job, spu, c_lib, oh):
    b = job.get("B", B_MAX)
    return oh + spu * min(b, c_lib)


def estimate(plan, lib, ohs):
    """lib: {v: (wall_s, C_lib_actual)}; ohs: danh sach chi phi co dinh (s)."""
    oh_med, oh_max = statistics.median(ohs), max(ohs)
    rows, per_m = [], {}
    for m, vs in plan.items():
        tot_med = tot_max = 0.0
        n = 0
        for t, s in vs:
            v = SJ.variant(t, s)
            wall, c = lib[v]
            spu = wall / c
            for j in SJ.p7_jobs(t, s):
                tot_med += job_seconds(j, spu, c, oh_med)
                tot_max += job_seconds(j, spu, c, oh_max)
                n += 1
            rows.append({"variant": v, "machine": m, "s_per_unit": round(spu, 4), "C_lib": c})
        per_m[m] = {"jobs": n, "hours_est": round(tot_med / 3600, 1), "hours_upper": round(tot_max / 3600, 1)}
    return {"overhead_s": {"median": oh_med, "max": oh_max, "samples": sorted(ohs)}, "variants": rows,
            "machines": per_m, "total_jobs": sum(x["jobs"] for x in per_m.values()),
            "total_hours_est": round(sum(x["hours_est"] for x in per_m.values()), 1),
            "total_hours_upper": round(sum(x["hours_upper"] for x in per_m.values()), 1),
            "wall_clock_hours_est": max(x["hours_est"] for x in per_m.values()),
            "wall_clock_hours_upper": max(x["hours_upper"] for x in per_m.values())}


def md(e, plan_name):
    L_ = [f"# Uoc luong gio may pilot P7 (hang doi `{plan_name}`, {e['total_jobs']} job)", "",
          f"Chi phi co dinh moi job (vong 1, ceiling): trung vi {e['overhead_s']['median']} s, max "
          f"{e['overhead_s']['max']} s (mau {e['overhead_s']['samples']}).", "",
          "| may | job | gio (uoc luong) | gio (can tren) |", "|---|---|---|---|"]
    for m, x in e["machines"].items():
        L_.append(f"| {m} | {x['jobs']} | {x['hours_est']} | {x['hours_upper']} |")
    L_ += ["", f"Tong {e['total_hours_est']} h may (can tren {e['total_hours_upper']} h); song song 3 may: "
           f"~{e['wall_clock_hours_est']} h dong ho (can tren {e['wall_clock_hours_upper']} h).", "",
           "Gia dinh: che do full (Suricata bat) co the cham hon ceiling vong 1; chi phi co dinh chiem phan lon."]
    return "\n".join(L_) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--states", nargs="+", required=True)
    ap.add_argument("--plan", default="pilot")
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p7", "pilot_estimate"))
    a = ap.parse_args(argv)
    lib = {}
    for v in sorted(os.listdir(a.src)):
        f = os.path.join(a.src, v, "export", "lib_result.json")
        if os.path.exists(f):
            r = json.load(open(f, encoding="utf-8"))
            lib[v] = (r["wall_s"], r["C_lib_actual"])
    states = [json.load(open(p, encoding="utf-8")) for p in a.states]
    e = estimate(SJ.PLANS[a.plan], lib, overheads(states, {v: w for v, (w, _) in lib.items()}))
    ST.write_json_atomic(a.out + ".json", e)
    with open(a.out + ".md", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(md(e, a.plan))
    print(md(e, a.plan))
    return 0


if __name__ == "__main__":
    sys.exit(main())
