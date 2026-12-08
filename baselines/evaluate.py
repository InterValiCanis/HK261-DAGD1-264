"""Danh gia GD1 (T1 quet ngan sach, T2 gap thich nghi, T3 Spearman, T7 Pareto theo B, T8 P/R/F1 theo loai,
T9 phan ra WAF). Doc baselines/out/eval/*.json (sweep ET Open + CRS detect PL2) -> baselines/results/eval/."""
import csv, glob, json, os, statistics as st, sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "range", "gen"))
from baselines.runner import CRS_PL

BUDGETS = (25, 50, 100, 200, 500)
VIEWS = ("waf", "waf_pl2", "ids", "ids_et", "zeek")
DIMS = ("requests",) + VIEWS + ("cpu_ms",)
TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")
BUDGET_AWARE = {"greedy_static_yield"}            # chi policy nay doc budget_left de chon action
FIXED = ("passive_only", "fixed_low", "fixed_default", "fixed_aggressive", "greedy_static_yield",
         "auto_recon_historical", "default_top10", "fixed_webports")
SAME_POOL = ("fixed_default", "random", "bandit_eps")  # cung tap action profile default, khac thu tu
ORDER = FIXED[:4] + ("random", "greedy_static_yield", "bandit_eps", "default_top10", "fixed_webports", "auto_recon_historical")
with open(os.path.join(ROOT, "range", "rules", "crs", "crs-4.30.0-paranoia.json"), encoding="utf-8") as _fh:
    CRS_MSG = json.load(_fh)["rule_msg"]

def load(out_dir):
    runs = []
    for p in sorted(glob.glob(os.path.join(out_dir, "t0*.json"))):
        if p.endswith("_DEGRADED.json"):
            continue
        with open(p, encoding="utf-8") as fh:
            r = json.load(fh)
        stem = os.path.basename(p)[:-5]
        r["_kind"] = "chk" if "_chkB" in stem else "main"
        r["_B"] = r["budget"]["max_requests"]
        runs.append(r)
    return runs

def at_budget(run, B):
    """Ngu nghia gateway (pre-check mem): buoc k chay neu tong request TRUOC no < B."""
    t, k = run["trace"], -1
    for i, s in enumerate(t):
        before = t[i - 1]["cum_cost"]["requests"] if i else 0
        if before >= B:
            break
        k = i
    hard = [s for s in t if s["cum_cost"]["requests"] <= B]
    if k < 0:
        return {"recall": 0.0, "precision": 0.0, "requests": 0, "cpu_ms": 0, **dict.fromkeys(VIEWS, 0),
                "n_actions": 0, "cov_hard": 0.0}
    s = t[k]
    return {"recall": s["prf1"]["overall"]["recall"], "precision": s["prf1"]["overall"]["precision"],
            "requests": s["cum_cost"]["requests"], "cpu_ms": s["cum_cost"].get("cpu_ms", 0),
            **{v: s["cum_footprint_by_view"].get(v, 0) for v in VIEWS}, "n_actions": k + 1,
            "cov_hard": hard[-1]["prf1"]["overall"]["recall"] if hard else 0.0}

def med(xs):
    xs = [x for x in xs if x is not None]
    return st.median(xs) if xs else None

def write(path, rows, header=None):
    if not rows and not header:
        return
    keys = list(dict.fromkeys(k for r in rows for k in r)) or header
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader(); w.writerows(rows)

def spearman(x, y):
    def ranks(v):
        order = sorted(range(len(v)), key=lambda i: v[i])
        r = [0.0] * len(v); i = 0
        while i < len(v):
            j = i
            while j + 1 < len(v) and v[order[j + 1]] == v[order[i]]:
                j += 1
            for k in range(i, j + 1):
                r[order[k]] = (i + j) / 2 + 1
            i = j + 1
        return r
    if len(x) < 3:
        return None
    rx, ry = ranks(x), ranks(y)
    mx, my = st.mean(rx), st.mean(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = (sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry)) ** 0.5
    return num / den if den else None

def pareto(points):
    """points: {policy: (benefit, cost)} -> {policy: [dominators]}"""
    return {p: sorted(q for q, (b2, c2) in points.items() if q != p and b2 >= b and c2 <= c and (b2 > b or c2 < c))
            for p, (b, c) in points.items()}

# ---------------- T1 + T7 ----------------
def budget_table(runs):
    main = [r for r in runs if r["_kind"] == "main"]
    rows = []
    for r in main:
        pol, topo = r["policy"], r["topology"]
        if r["_B"] == 500:
            for B in BUDGETS:
                if pol in BUDGET_AWARE and B != 500:
                    continue
                rows.append({"topology": topo, "policy": pol, "rep": r["rep"], "B": B,
                             "source": "run" if B == 500 else "prefix_of_B500", **at_budget(r, B)})
        elif pol in BUDGET_AWARE:
            rows.append({"topology": topo, "policy": pol, "rep": r["rep"], "B": r["_B"], "source": "run",
                         **at_budget(r, r["_B"])})
    return rows

def summary(rows):
    g = defaultdict(list)
    for r in rows:
        g[(r["topology"], r["policy"], r["B"])].append(r)
    out = []
    for (t, p, B), v in sorted(g.items()):
        d = {"topology": t, "policy": p, "B": B, "n": len(v)}
        for m in ("recall", "precision", "cov_hard") + DIMS:
            xs = [x[m] for x in v]
            d[m] = med(xs)
            if m in ("recall", "cov_hard"):
                d[m + "_min"], d[m + "_max"] = min(xs), max(xs)
        out.append(d)
    return out

def spot_check(runs):
    main = {(r["topology"], r["policy"], r["rep"]): r for r in runs if r["_kind"] == "main" and r["_B"] == 500}
    out = []
    for r in runs:
        if r["_kind"] != "chk":
            continue
        ref = main.get((r["topology"], r["policy"], r["rep"]))
        if not ref:
            continue
        a, b = at_budget(r, r["_B"]), at_budget(ref, r["_B"])
        diff = {m: a[m] - b[m] for m in ("recall", "requests", "n_actions") + VIEWS}
        out.append({"topology": r["topology"], "policy": r["policy"], "rep": r["rep"], "B": r["_B"],
                    "run_recall": a["recall"], "prefix_recall": b["recall"], "run_requests": a["requests"],
                    "prefix_requests": b["requests"], **{f"d_{m}": v for m, v in diff.items()},
                    "exact_recall_req_actions": diff["recall"] == 0 and diff["requests"] == 0 and diff["n_actions"] == 0})
    return out

def b_star(runs):
    """B* = ngan sach nho nhat ma tu do tro len moi policy cung-tap-action (default/random/bandit) cho cung recall."""
    out = []
    main = [r for r in runs if r["_kind"] == "main" and r["_B"] == 500]
    for topo in sorted({r["topology"] for r in main}):
        grp = [r for r in main if r["topology"] == topo and r["policy"] in SAME_POOL]
        diverge = [b for b in range(1, 501) if len({round(at_budget(r, b)["recall"], 6) for r in grp}) > 1]
        pool = med([r["trace"][-1]["cum_cost"]["requests"] for r in grp if r["policy"] == "fixed_default"])
        out.append({"topology": topo, "n_runs": len(grp), "pool_requests_default": pool,
                    "first_divergent_B": min(diverge) if diverge else None,
                    "B_star": (max(diverge) + 1) if diverge else None,
                    "grid_divergent": " ".join(str(b) for b in BUDGETS if b in diverge)})
    return out

def pareto_rows(summ):
    out = []
    g = defaultdict(dict)
    for s in summ:
        g[(s["topology"], s["B"])][s["policy"]] = s
    for (t, B), pols in sorted(g.items()):
        for cost in ("ids", "ids_et", "waf_pl2", "requests"):
            dom = pareto({p: (s["recall"], s[cost]) for p, s in pols.items()})
            for p, d in dom.items():
                out.append({"topology": t, "B": B, "cost": cost, "policy": p, "recall": pols[p]["recall"],
                            "cost_value": pols[p][cost], "front": not d, "dominated_by": " ".join(d)})
    return out

# ---------------- T2 ----------------
def gap(summ):
    out = []
    by = {(s["topology"], s["policy"], s["B"]): s for s in summ}
    topos = sorted({s["topology"] for s in summ})
    for B in BUDGETS:
        cand = [p for p in FIXED if all((t, p, B) in by for t in topos)]
        R = {(t, p): by[(t, p, B)]["recall"] for t in topos for p in cand}
        best_t = {t: max(R[(t, p)] for p in cand) for t in topos}
        oracle_R = st.mean(best_t.values())
        mean_R = {p: st.mean(R[(t, p)] for t in topos) for p in cand}
        row = {"B": B, "fixed_policies": " ".join(cand), "oracle_recall": oracle_R,
               "global_recall": max(mean_R.values()), "gap_recall": oracle_R - max(mean_R.values()),
               "oracle_pick_recall": " ".join(f"{t}:{'/'.join(p for p in cand if R[(t, p)] == best_t[t])}" for t in topos)}
        for d in DIMS:
            # oracle theo topo: dat recall toi da cua topo do, roi re nhat theo d; global: 1 policy cho moi topo,
            # recall trung binh cao nhat, hoa -> re nhat theo d.
            C = {(t, p): by[(t, p, B)][d] for t in topos for p in cand}
            orc = {t: min((p for p in cand if R[(t, p)] == best_t[t]), key=lambda p: C[(t, p)]) for t in topos}
            gbl = min((p for p in cand if mean_R[p] == max(mean_R.values())), key=lambda p: st.mean(C[(t, p)] for t in topos))
            oc, gc = st.mean(C[(t, orc[t])] for t in topos), st.mean(C[(t, gbl)] for t in topos)
            row.update({f"oracle_{d}": oc, f"global_{d}": gc, f"gap_{d}": gc - oc,
                        f"gap_{d}_rel": (gc - oc) / gc if gc else None,
                        f"oracle_pick_{d}": " ".join(f"{t}:{orc[t]}" for t in topos), f"global_pick_{d}": gbl})
        out.append(row)
    return out

# ---------------- T3 ----------------
def spearman_rows(runs):
    main = [r for r in runs if r["_kind"] == "main" and r["_B"] == 500]
    out = []
    steps = [s for r in main for s in r["trace"]]
    for v in VIEWS:
        x = [s["cost"]["requests"] for s in steps]; y = [s["footprint_by_view"].get(v, 0) for s in steps]
        out.append({"level": "action", "scope": "all", "view": v, "n": len(x), "rho": spearman(x, y), "alerts_total": sum(y)})
        for a in sorted({s["action"]["name"] for s in steps}):
            sub = [s for s in steps if s["action"]["name"] == a]
            xs = [s["cost"]["requests"] for s in sub]; ys = [s["footprint_by_view"].get(v, 0) for s in sub]
            out.append({"level": "action", "scope": a, "view": v, "n": len(xs), "rho": spearman(xs, ys), "alerts_total": sum(ys)})
        x = [r["trace"][-1]["cum_cost"]["requests"] for r in main if r["trace"]]
        y = [r["trace"][-1]["cum_footprint_by_view"].get(v, 0) for r in main if r["trace"]]
        out.append({"level": "run", "scope": "all", "view": v, "n": len(x), "rho": spearman(x, y), "alerts_total": sum(y)})
        for t in sorted({r["topology"] for r in main}):
            sub = [r for r in main if r["topology"] == t and r["trace"]]
            out.append({"level": "run", "scope": t, "view": v, "n": len(sub),
                        "rho": spearman([r["trace"][-1]["cum_cost"]["requests"] for r in sub],
                                        [r["trace"][-1]["cum_footprint_by_view"].get(v, 0) for r in sub]),
                        "alerts_total": sum(r["trace"][-1]["cum_footprint_by_view"].get(v, 0) for r in sub)})
    return out

# ---------------- T8 ----------------
def prf_rows(runs):
    from groundtruth import generate_facts
    from loader import load_spec
    main = [r for r in runs if r["_kind"] == "main" and r["_B"] == 500]
    gt = {t: {(getattr(k[0], "value", k[0]), k[1]) for k in generate_facts(load_spec(os.path.join(ROOT, "range", "spec", f"{t}.yaml")))}
          for t in {r["topology"] for r in main}}
    g = defaultdict(list)
    fps = Counter()
    for r in main:
        g[(r["policy"], r["topology"])].append(r)
        for f in r["facts"]:
            if f["state"] != "stale" and (f["type"], f["value"]) not in gt[r["topology"]]:
                fps[(r["topology"], r["policy"], f["type"], f["value"])] += 1
    out = []
    for (p, t), v in sorted(g.items()):
        for ty in TYPES + ("overall",):
            ms = [r["final"].get(ty) for r in v]
            if not any(ms):
                continue
            ms = [m for m in ms if m]
            out.append({"policy": p, "topology": t, "type": ty, "n_runs": len(ms),
                        "precision": med([m["precision"] for m in ms]), "recall": med([m["recall"] for m in ms]),
                        "f1": med([m["f1"] for m in ms]), "tp": med([m["tp"] for m in ms]),
                        "fp": med([m["fp"] for m in ms]), "fn": med([m["fn"] for m in ms])})
    fp_rows = [{"topology": t, "policy": p, "type": ty, "value": val, "n_runs": n,
                "n_runs_total": len(g[(p, t)])} for (t, p, ty, val), n in sorted(fps.items())]
    return out, fp_rows

# ---------------- T9 ----------------
def waf_rows(runs, label):
    c = Counter()
    for r in runs:
        if r.get("_kind", "main") != "main" or r.get("_B", 500) != 500:
            continue
        for s in r["trace"]:
            for k, v in s["cost"]["alerts"].items():
                if k.startswith("waf:"):
                    rid = k.split(":", 1)[1].split("|")[0]
                    c[(r["policy"], s["action"]["name"], rid)] += v
    tot1 = sum(v for (_, _, rid), v in c.items() if (CRS_PL.get(rid) or 1) <= 1)
    out = []
    for (p, a, rid), v in sorted(c.items()):
        pl = CRS_PL.get(rid) or 1
        out.append({"dataset": label, "policy": p, "adapter": a, "rule_id": rid, "paranoia_level": pl,
                    "msg": CRS_MSG.get(rid), "alerts": v})
    by_rule = Counter()
    for (p, a, rid), v in c.items():
        by_rule[rid] += v
    return out, by_rule, tot1

def main(out_dir, res_dir, m3_dir):
    runs = load(out_dir)
    if not runs:
        sys.exit("khong co run trong " + out_dir)
    os.makedirs(res_dir, exist_ok=True)
    bt = budget_table(runs); summ = summary(bt)
    write(os.path.join(res_dir, "budget_sweep.csv"), bt)
    write(os.path.join(res_dir, "budget_summary.csv"), summ)
    sc = spot_check(runs); write(os.path.join(res_dir, "prefix_spotcheck.csv"), sc)
    bs = b_star(runs); write(os.path.join(res_dir, "b_star.csv"), bs)
    pr = pareto_rows(summ); write(os.path.join(res_dir, "pareto_by_budget.csv"), pr)
    gp = gap(summ); write(os.path.join(res_dir, "adaptivity_gap.csv"), gp)
    sp = spearman_rows(runs); write(os.path.join(res_dir, "spearman.csv"), sp)
    prf, fps = prf_rows(runs)
    write(os.path.join(res_dir, "prf_by_type.csv"), prf); write(os.path.join(res_dir, "false_positives.csv"), fps,
                                                                  header=["topology", "policy", "type", "value", "n_runs", "n_runs_total"])
    wr, by_rule, tot1 = waf_rows(runs, "eval_ET_PL2")
    m3 = []
    for p in sorted(glob.glob(os.path.join(m3_dir, "t0*.json"))):
        if not p.endswith("_DEGRADED.json"):
            with open(p, encoding="utf-8") as fh:
                m3.append(json.load(fh))
    wr3, by_rule3, tot13 = waf_rows([r for r in m3 if not r.get("variant")], "M3")
    write(os.path.join(res_dir, "waf_rules.csv"), wr + wr3)
    return dict(runs=runs, summ=summ, sc=sc, bs=bs, pr=pr, gp=gp, sp=sp, prf=prf, fps=fps, wr=wr,
                by_rule=by_rule, tot1=tot1, wr3=wr3, by_rule3=by_rule3, tot13=tot13)

def report(R):
    summ = R["summ"]
    topos = sorted({s["topology"] for s in summ})
    by = {(s["topology"], s["policy"], s["B"]): s for s in summ}
    print(f"{len(R['runs'])} run (main+chk)")
    for metric in ("recall", "cov_hard", "ids", "ids_et", "waf_pl2", "requests"):
        print(f"\n== T1 {metric} theo B (median) ==")
        for t in topos:
            print(f" [{t}] " + " ".join(f"{B:>6d}" for B in BUDGETS))
            for p in ORDER:
                cells = []
                for B in BUDGETS:
                    s = by.get((t, p, B))
                    cells.append("     -" if not s else (f"{s[metric]:6.2f}" if metric in ("recall", "cov_hard") else f"{s[metric]:6g}"))
                print(f"   {p:22s}" + " ".join(cells))
    print("\n== spot-check prefix (run that o B vs prefix cua B500) ==")
    for c in R["sc"]:
        print(f"  {c['topology']} {c['policy']:22s} B={c['B']:3d} recall {c['run_recall']:.3f}/{c['prefix_recall']:.3f} req {c['run_requests']}/{c['prefix_requests']} exact={c['exact_recall_req_actions']} d_ids={c['d_ids']} d_ids_et={c['d_ids_et']} d_waf_pl2={c['d_waf_pl2']}")
    print("\n== B* ==")
    for b in R["bs"]:
        print(f"  {b}")
    print("\n== T2 gap ==")
    for g in R["gp"]:
        print(f"  B={g['B']:3d} recall oracle={g['oracle_recall']:.3f} global={g['global_recall']:.3f} GAP={g['gap_recall']:.3f} | "
              + " ".join(f"{d}:{g[f'gap_{d}']:.1f}({(g[f'gap_{d}_rel'] or 0)*100:.0f}%)" for d in DIMS)
              + f" | global={g['global_pick_ids']}")
    print("\n== T3 Spearman (requests vs alerts) ==")
    for s in R["sp"]:
        if s["scope"] in ("all",) or s["level"] == "action":
            if s["rho"] is not None:
                print(f"  {s['level']:6s} {s['scope']:18s} {s['view']:8s} n={s['n']:5d} rho={s['rho']:+.3f} total={s['alerts_total']}")
    print("\n== T7 Pareto (recall, ids) moi B ==")
    for t in topos:
        for B in BUDGETS:
            rows = [r for r in R["pr"] if r["topology"] == t and r["B"] == B and r["cost"] == "ids"]
            front = sorted((r for r in rows if r["front"]), key=lambda r: r["cost_value"])
            print(f"  [{t} B={B}] front: " + ", ".join(f"{r['policy']}({r['recall']:.2f},{r['cost_value']:g})" for r in front))
    print("\n== T8 overall P/R/F1 + FP ==")
    for r in R["prf"]:
        if r["type"] == "overall" and r["fp"]:
            print(f"  {r['topology']} {r['policy']:22s} P={r['precision']:.3f} R={r['recall']:.3f} F1={r['f1']:.3f} fp={r['fp']}")
    print("  FP facts:", sorted({(f['topology'], f['type'], f['value']) for f in R["fps"]}))
    print("\n== T9 WAF theo rule ==")
    for lab, br, tot1 in (("eval", R["by_rule"], R["tot1"]), ("M3", R["by_rule3"], R["tot13"])):
        tot = sum(br.values())
        print(f"  [{lab}] tong={tot} (PL1={tot1}): " + ", ".join(f"{k}(PL{CRS_PL.get(k) or 1},{v},{v/tot*100:.0f}%)" for k, v in br.most_common()))
    agg = Counter()
    for w in R["wr"]:
        agg[(w["adapter"], w["rule_id"])] += w["alerts"]
    print("  [eval] theo adapter x rule:", agg.most_common(12))

if __name__ == "__main__":
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "out", "eval")
    res_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "results", "eval")
    m3_dir = sys.argv[3] if len(sys.argv) > 3 else os.path.join(HERE, "out")
    report(main(out_dir, res_dir, m3_dir))
