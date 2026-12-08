"""Xuat CSV ve bieu do tu run eval da luu (khong chay lai):
exports/coverage_budget.csv (recall theo B, bac thang) + exports/pareto.csv (recall vs alert ET Open)
+ exports/utility_by_facttype.csv (TP/GT theo loai fact, tinh lai U = sum_k w_k*|F∩GT|_k)."""
import os, sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from baselines.evaluate import load, at_budget, med, write, BUDGET_AWARE, FIXED, ORDER, TYPES, ROOT

GRID = sorted({10, 25} | set(range(40, 501, 15)) | {50, 100, 200, 500})
PARETO_B = (100, 500)

def tp_at(run, B, ty="overall"):
    t, k = run["trace"], -1
    for i in range(len(t)):
        if (t[i - 1]["cum_cost"]["requests"] if i else 0) >= B:
            break
        k = i
    return t[k]["prf1"].get(ty, {}).get("tp", 0) if k >= 0 else 0

def breakpoints(run):
    t = run["trace"]
    return {(t[i - 1]["cum_cost"]["requests"] if i else 0) + 1 for i in range(len(t))}

def coverage(runs, topos):
    main = [r for r in runs if r["_kind"] == "main" and r["topology"] in topos]
    g = defaultdict(list)
    for r in main:
        g[(r["topology"], r["policy"])].append(r)
    out = []
    for (t, p), rs in sorted(g.items(), key=lambda x: (x[0][0], ORDER.index(x[0][1]))):
        if p in BUDGET_AWARE:
            by_b = defaultdict(list)
            for r in rs:
                by_b[r["_B"]].append(r)
            pts = [(B, v, "run") for B, v in sorted(by_b.items())]
        else:
            b500 = [r for r in rs if r["_B"] == 500]
            bs = sorted(set(GRID) | {b for r in b500 for b in breakpoints(r) if b <= 500})
            pts = [(B, b500, "prefix_of_B500") for B in bs]
        for B, v, src in pts:
            a = [at_budget(r, B) for r in v]
            out.append({"topology": t, "policy": p, "B": B, "recall": med(x["recall"] for x in a),
                        "coverage_absolute": med(tp_at(r, B) for r in v),
                        "requests_used": med(x["requests"] for x in a), "recall_hard": med(x["cov_hard"] for x in a),
                        "source": src, "n_reps": len(v)})
    return out

def pareto_rows(runs):
    main = [r for r in runs if r["_kind"] == "main"]
    g = defaultdict(list)
    for r in main:
        for B in PARETO_B:
            if r["policy"] in BUDGET_AWARE and r["_B"] != B:
                continue
            if r["policy"] not in BUDGET_AWARE and r["_B"] != 500:
                continue
            g[(r["topology"], B, r["policy"])].append(at_budget(r, B))
    out = []
    for (t, B, p), a in sorted(g.items(), key=lambda x: (x[0][0], x[0][1], ORDER.index(x[0][2]))):
        out.append({"topology": t, "policy": p, "B": B, "recall": med(x["recall"] for x in a),
                    "alerts_et_open": med(x["ids_et"] for x in a), "alerts_ids_selfwritten": med(x["ids"] for x in a),
                    "alerts_waf_pl2": med(x["waf_pl2"] for x in a), "requests_total": med(x["requests"] for x in a),
                    "source": "run" if p in BUDGET_AWARE or B == 500 else "prefix_of_B500"})
    for t, B in sorted({(r["topology"], r["B"]) for r in out}):
        cand = [r for r in out if r["topology"] == t and r["B"] == B and r["policy"] in FIXED]
        best = min(cand, key=lambda r: (-r["recall"], r["alerts_et_open"], r["requests_total"]))
        out.append({**best, "policy": "oracle_best_fixed", "source": "pick=" + best["policy"]})
    return out

def utility_rows(runs):
    from groundtruth import generate_facts
    from loader import load_spec
    main = [r for r in runs if r["_kind"] == "main"]
    gt = {}
    for t in sorted({r["topology"] for r in main}):
        keys = generate_facts(load_spec(os.path.join(ROOT, "range", "spec", f"{t}.yaml")))
        gt[t] = {ty: sum(1 for k in keys if getattr(k[0], "value", k[0]) == ty) for ty in TYPES}
    g = defaultdict(list)
    for r in main:
        for B in PARETO_B:
            if (r["_B"] == B) if r["policy"] in BUDGET_AWARE else (r["_B"] == 500):
                g[(r["topology"], r["policy"], B)].append(r)
    out = []
    for (t, p, B), rs in sorted(g.items(), key=lambda x: (x[0][0], ORDER.index(x[0][1]), x[0][2])):
        for ty in TYPES:
            out.append({"topology": t, "policy": p, "B": B, "fact_type": ty,
                        "tp": med(tp_at(r, B, ty) for r in rs), "gt": gt[t][ty]})
    return out

def main(out_dir, exp_dir):
    runs = load(out_dir)
    os.makedirs(exp_dir, exist_ok=True)
    cov = coverage(runs, ("t01", "t03")); par = pareto_rows(runs)
    write(os.path.join(exp_dir, "coverage_budget.csv"), cov)
    write(os.path.join(exp_dir, "pareto.csv"), par)
    ut = utility_rows(runs); write(os.path.join(exp_dir, "utility_by_facttype.csv"), ut)
    print(f"{len(runs)} run -> coverage_budget.csv ({len(cov)} hang), pareto.csv ({len(par)} hang)")

if __name__ == "__main__":
    a = sys.argv[1:]
    main(a[0] if a else os.path.join(HERE, "out", "eval"), a[1] if len(a) > 1 else os.path.join(HERE, "..", "exports"))
