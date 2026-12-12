"""TASK 24 (RESULT 24): chấm vòng 2 theo GT v3 (cùng bộ chấm Q1 + cách bổ sung neutral/routing như 21d) và so với cận
trên RESULT 26. A′ không dùng trong báo cáo.

    python scripts/p4_round2_summary.py --src D:/round2_src [--v3 exports/gt_v3/may-nha]
        -> exports/p4/round2/summary.{md,json}

--src/<v>/{export/, build/}: thư mục export của run vòng 2 (lib_result.json, attacker_facts.json, lib_log.jsonl,
run_manifest.json) + build (resolved_manifest.json) — gom từ các máy (results/<máy>-round2-*).
Luật khai trước (TASK 27): biến thể chạy ở cả Oracle và máy khác -> chấm bằng run Azure/máy nhà.
"""
import argparse
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from reconf.lib import score as SC, storage as ST  # noqa: E402
from v2 import generate as gen  # noqa: E402
import gt_v3_21d as D21  # noqa: E402

OUT = os.path.join(ROOT, "exports", "p4", "round2", "summary")
VARIANTS = ["t01-s1", "t01-s2", "t02-s1", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2"]
TYPES = SC.TYPES
THRESH = 0.85
EV5_MIN = 50000                     # = 5 x B_max (exports/p4/round1/summary.json ev5.threshold)


def _j(p):
    return json.load(open(p, encoding="utf-8"))


def score_variant(v, src, base):
    tid, seed = v.split("-s")
    m = gen.resolve(tid, int(seed))
    gt3, _ = D21.load_v3(base, v)
    assert gen.manifest_hash(m) == gt3["manifest_sha256"], v
    g3, neu = D21.scorer_gt(gt3, m)
    e = os.path.join(src, v, "export")
    facts = _j(os.path.join(e, "attacker_facts.json"))
    man = _j(os.path.join(e, "run_manifest.json"))
    slot = man.get("slot") or 0
    if slot:                                           # fact theo IP cua khe -> IP logic (khe 0) nhu GT
        from reconf.lib.slot import Slot
        sl = Slot(int(slot))
        facts = [dict(f, value=sl.unmap_ip(f["value"])) for f in facts]
    fd = {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}, "step": f.get("step"), "action": f.get("action")}
          for f in facts}
    r, hits, _ = SC.recall(g3, fd, neutral=neu)
    lr = _j(os.path.join(e, "lib_result.json"))
    ro = lr.get("rate_observed") or {}
    miss = sorted(f"{t}|{x['value']}" for t in TYPES for x in g3["facts"] if x["type"] == t and not hits[t].get(x["value"]))
    hit = sorted(f"{t}|{x['value']}" for t in TYPES for x in g3["facts"] if x["type"] == t and hits[t].get(x["value"]))
    return {"macro": r["macro"], "per_type": {t: r["per_type"][t] for t in TYPES},
            "neutral_by_rule": r.get("neutral_by_rule"), "C_lib": lr.get("C_lib_actual"),
            "C_lib_cmax": lr.get("C_lib_cmax"), "wall_h": round((lr.get("wall_s") or 0) / 3600, 2),
            "library_config_sha256": lr.get("library_config_sha256"), "commit": man.get("commit"),
            "machine_id": man.get("machine_id") or (open(os.path.join(src, v, "machine.txt")).read().strip()
                                                    if os.path.exists(os.path.join(src, v, "machine.txt")) else None),
            "slot": slot,
            "rate": {"worker_net_max_1s": ro.get("worker_net_max_1s"), "nuclei_net_max_1s": ro.get("nuclei_net_max_1s"),
                     "threshold": ro.get("threshold_worker"), "violations": len(ro.get("violations") or [])},
            "clock_steps": man.get("clock_steps"), "kernel_drops": (man.get("sniffer") or {}).get("kernel_drops"),
            "restarts": lr.get("restarts") or {}, "hit": hit, "miss": miss}


def compare_bound(v, x, rec, bnd):
    """So với cận trên RESULT 26: muc du bao thu them (gained_items) đạt/chưa; mục đạt ngoài dự báo."""
    b = bnd["variants"].get(v) or {}
    r1_miss = {f"{m['type']}|{m['value']}" for m in rec[v]["miss_v3_round1"]}
    predicted = set(b.get("gained_items") or [])
    hit = set(x["hit"])
    return {"upper_r26": b.get("upper_r2_v3"), "round1_v3": rec[v]["round1"]["v3"]["macro"],
            "predicted_gain": len(predicted), "predicted_gain_hit": len(predicted & hit),
            "predicted_gain_missed": sorted(predicted - hit),
            "gain_beyond_forecast": sorted((hit & r1_miss) - predicted),
            "lost_vs_round1": sorted(set(x["miss"]) - r1_miss)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--title", default=None)
    a = ap.parse_args(argv)
    rec = _j(os.path.join(ROOT, "exports", "gt_v3", "recompute.json"))
    bnd = _j(os.path.join(ROOT, "exports", "gt_v3", "r2_bound_v3_task26.json"))
    res = {"threshold": THRESH, "ev5_min": EV5_MIN, "variants": {}}
    for v in VARIANTS:
        if not os.path.isdir(os.path.join(a.src, v, "export")):
            res["variants"][v] = {"missing": True}
            continue
        x = score_variant(v, a.src, a.v3)
        x["vs_bound"] = compare_bound(v, x, rec, bnd)
        x["valid"] = (x["rate"]["violations"] == 0 and not x["restarts"] and not x["clock_steps"]
                      and x["kernel_drops"] in (0, None))
        x["pass_085"] = x["macro"] >= THRESH
        res["variants"][v] = x
        print(v, x["machine_id"], x["macro"], "C_lib", x["C_lib"], "valid", x["valid"], flush=True)
    done = {v: x for v, x in res["variants"].items() if not x.get("missing")}
    res["n_scored"] = len(done)
    res["n_pass_085"] = sum(1 for x in done.values() if x["pass_085"] and x["valid"])
    res["min_C_lib"] = min((x["C_lib"] for x in done.values() if x["C_lib"]), default=None)
    res["ev5_ok"] = res["min_C_lib"] is not None and res["min_C_lib"] >= EV5_MIN
    res["hashes"] = sorted({x["library_config_sha256"] for x in done.values()})
    if a.title:
        res["title"] = a.title
    ST.write_json_atomic(a.out + ".json", res)
    ST.write_text_atomic(a.out + ".md", render(res))


def _f(x):
    return "-" if x is None else f"{x:.4f}".replace(".", ",")


def render(res):
    L = ["# " + res.get("title", "Vòng 2 (cuối) — recall theo GT v3 (RESULT 24)"), "",
         f"Bộ chấm: score.recall (Q1) + neutral/routing như 21d; GT v3 = exports/gt_v3/may-nha/<v>/run1/gt_v3_final.json. "
         f"A′ không dùng. Hash thư viện: {', '.join(h[:8] for h in res['hashes'])}. Đạt: macro ≥ {res['threshold']} "
         f"và run hợp lệ (0 vi phạm tốc độ, 0 restart, 0 bước đồng hồ, 0 gói rớt).", "",
         f"**Đạt 0,85: {res['n_pass_085']}/{res['n_scored']}** biến thể đã chấm. EV5: min C_lib = {res['min_C_lib']} "
         f"(≥ {res['ev5_min']}: {'đạt' if res['ev5_ok'] else 'KHÔNG'}).", "",
         "| biến thể | máy | vòng 1 v3 | **vòng 2 v3** | cận trên R26 | ≥0,85 | hợp lệ | " + " | ".join(TYPES)
         + " | C_lib | giờ | worker/nuclei max 1 s |",
         "|---|---|---|---|---|---|---|" + "---|" * len(TYPES) + "---|---|---|"]
    for v, x in res["variants"].items():
        if x.get("missing"):
            L.append(f"| {v} | (chưa có) |" + " |" * (9 + len(TYPES)))
            continue
        b = x["vs_bound"]
        L.append(f"| {v} | {x['machine_id']} | {_f(b['round1_v3'])} | **{_f(x['macro'])}** | {_f(b['upper_r26'])} | "
                 f"{'đạt' if x['pass_085'] else 'chưa'} | {'có' if x['valid'] else 'KHÔNG'} | "
                 + " | ".join(f"{x['per_type'][t]['found']}/{x['per_type'][t]['total']}" for t in TYPES)
                 + f" | {x['C_lib']} | {x['wall_h']} | {x['rate']['worker_net_max_1s']}/{x['rate']['nuclei_net_max_1s']} |")
    L += ["", "## So với cận trên RESULT 26 (mục dự báo thu thêm / ngoài dự báo / mất so vòng 1)", "",
          "| biến thể | dự báo thu thêm | đạt | chưa đạt | thu ngoài dự báo | mất so vòng 1 |", "|---|---|---|---|---|---|"]
    for v, x in res["variants"].items():
        if x.get("missing"):
            continue
        b = x["vs_bound"]
        L.append(f"| {v} | {b['predicted_gain']} | {b['predicted_gain_hit']} | {len(b['predicted_gain_missed'])} | "
                 f"{len(b['gain_beyond_forecast'])} | {len(b['lost_vs_round1'])} |")
    L += ["", "## Mục dự báo nhưng chưa đạt (theo loại|app)", ""]
    c = Counter()
    for v, x in res["variants"].items():
        if not x.get("missing"):
            c.update(i.split("|")[0] for i in x["vs_bound"]["predicted_gain_missed"])
    L += [f"- {k}: {n}" for k, n in c.most_common()] or ["- (không)"]
    L += ["", "Chi tiết từng mục: summary.json (vs_bound.*, hit, miss)."]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    main()
