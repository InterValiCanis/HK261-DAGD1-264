"""Tang tong hop baseline: doc baselines/out/*.json -> dataset, thong ke, Pareto, cross-over.
Khong gop thanh mot diem so: utility va footprint giu rieng tung cot."""
import csv, glob, json, os, random, statistics as st, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from baselines.runner import summarize

TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")
CPS = (10, 25, 50, 100, 200)
STAT_METRICS = ("recall", "precision", "requests", "waf", "ids", "zeek", "cov@25", "cov@50", "cov@100",
                "cpu_ms", "mem_mb", "dup_rate", "dup_rate_noretry")
PARETO_PAIRS = (("recall", "ids"), ("recall", "requests"), ("recall", "cpu_ms"))
ORDER = ("passive_only", "fixed_low", "fixed_default", "fixed_aggressive", "random", "greedy_static_yield",
         "auto_recon_historical")
NOISE = ("requests", "ids", "zeek", "waf", "cpu_ms")

def dev_topologies(root):
    import yaml
    with open(os.path.join(root, "range", "spec", "manifest.yaml"), encoding="utf-8") as fh:
        return {t["id"] for t in yaml.safe_load(fh)["topologies"] if t["split"] == "dev"}

# Ti le request lap: cung khoa lop:dich:duong-dan da gui truoc do trong run, cong request retry 429.
def dup_stats(trace):
    if not trace or "req_keys" not in trace[0]:
        return None, None, None
    keys = [k for s in trace for k in s["req_keys"]]
    retries = sum(s["req_retries"] for s in trace)
    rep = len(keys) - len(set(keys))
    tot = len(keys) + retries
    return ((rep + retries) / tot if tot else 0.0), (rep / len(keys) if keys else 0.0), retries

def load_rows(out_dir, dev, variants=False):
    rows = []
    for p in sorted(glob.glob(os.path.join(out_dir, "*.json"))):
        if p.endswith("_DEGRADED.json"):
            continue
        with open(p, encoding="utf-8") as fh:
            r = json.load(fh)
        topo = r.get("topology") or os.path.basename(p).split("_")[0]
        if topo not in dev or bool(r.get("variant")) != variants:
            continue
        s = summarize(r, CPS)
        resp = r["trace"][-1]["cum_cost"]["responses"] if r["trace"] else {}
        f = r["final"]
        dup, dup_nr, retries = dup_stats(r["trace"])
        cum = r["trace"][-1]["cum_cost"] if r["trace"] else {}
        row = {"policy": r["policy"], "variant": r.get("variant") or "", "topology": topo, "rep": r.get("rep", os.path.basename(p)[:-5].rsplit("_", 1)[-1]),
               "precision": f["overall"]["precision"], "recall": f["overall"]["recall"], "f1": f["overall"]["f1"]}
        for t in TYPES:
            row[f"recall_{t}"] = f[t]["recall"] if t in f else None
        row.update({"requests": s["requests"], "wall_ms": s["wall_ms"], **{k: s["alerts"][k] for k in ("waf", "ids", "zeek")}})
        row.update({f"cov@{b}": s["coverage_at"][b] for b in CPS})
        row.update({"req_per_verified": s["req_per_verified"], "ttfv_requests": s["ttfv_requests"],
                    "resp_403": resp.get("403", 0), "resp_429": resp.get("429", 0),
                    "resp_timeout": resp.get("timeout", 0), "resp_error": resp.get("error", 0),
                    "cpu_ms": cum.get("cpu_ms"), "mem_mb": cum.get("mem_mb"),
                    "dup_rate": dup, "dup_rate_noretry": dup_nr, "retry_requests": retries,
                    "n_actions": s["n_actions"], "stop_reason": s["stop_reason"],
                    "reruns": r.get("reruns", 0), "degraded": r.get("degraded", False)})
        rows.append(row)
    return rows

def _boot_median_ci(xs, b=5000, seed=0):
    if len(xs) < 2:
        return xs[0], xs[0]
    rng = random.Random(seed)
    meds = sorted(st.median(rng.choices(xs, k=len(xs))) for _ in range(b))
    return meds[int(0.025 * b)], meds[int(0.975 * b) - 1]

def describe(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None
    q1, q3 = (st.quantiles(xs, n=4, method="inclusive")[i] for i in (0, 2)) if len(xs) > 1 else (xs[0], xs[0])
    lo, hi = _boot_median_ci(xs)
    return {"n": len(xs), "median": st.median(xs), "mean": st.mean(xs), "sd": st.stdev(xs) if len(xs) > 1 else 0.0,
            "q1": q1, "q3": q3, "iqr": q3 - q1, "ci95_lo": lo, "ci95_hi": hi}

def group(rows):
    g = {}
    for r in rows:
        g.setdefault((r["topology"], r["policy"]), []).append(r)
    return g

def stats(rows):
    return {k: {m: describe([r[m] for r in v]) for m in STAT_METRICS} for k, v in group(rows).items()}

def pareto(stat, topo, benefit, cost):
    pts = {p: (s[benefit]["median"], s[cost]["median"]) for (t, p), s in stat.items()
           if t == topo and s.get(benefit) and s.get(cost)}
    out = {}
    for p, (b, c) in pts.items():
        dom = [q for q, (b2, c2) in pts.items() if q != p and b2 >= b and c2 <= c and (b2 > b or c2 < c)]
        out[p] = {"benefit": b, "cost": c, "front": not dom, "dominated_by": sorted(dom)}
    return out

def _write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)

def main(out_dir, res_dir):
    root = os.path.join(HERE, "..")
    dev = dev_topologies(root)
    rows = load_rows(out_dir, dev)
    if not rows:
        sys.exit("khong co run nao trong " + out_dir)
    os.makedirs(res_dir, exist_ok=True)
    _write_csv(os.path.join(res_dir, "dataset.csv"), rows)
    with open(os.path.join(res_dir, "dataset.json"), "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=1)

    stat = stats(rows)
    flat = [{"topology": t, "policy": p, "metric": m, **d} for (t, p), ms in sorted(stat.items()) for m, d in ms.items() if d]
    _write_csv(os.path.join(res_dir, "stats.csv"), flat)
    with open(os.path.join(res_dir, "stats.json"), "w", encoding="utf-8") as fh:
        json.dump({f"{t}|{p}": ms for (t, p), ms in stat.items()}, fh, indent=1)

    topos = sorted({r["topology"] for r in rows})
    par_rows = []
    for t in topos:
        for b, c in PARETO_PAIRS:
            for p, d in sorted(pareto(stat, t, b, c).items()):
                par_rows.append({"topology": t, "benefit": b, "cost": c, "policy": p, "median_benefit": d["benefit"],
                                 "median_cost": d["cost"], "front": d["front"], "dominated_by": " ".join(d["dominated_by"])})
    _write_csv(os.path.join(res_dir, "pareto.csv"), par_rows)
    _write_csv(os.path.join(res_dir, "pareto_points.csv"),
               [{k: r[k] for k in ("topology", "policy", "rep", "recall", "ids", "requests", "zeek", "waf")} for r in rows])

    cross = []
    for t in topos:
        for p in ("fixed_default", "greedy_static_yield", "auto_recon_historical"):
            if (t, p) in stat:
                s = stat[(t, p)]
                svc = describe([r["recall_service"] for r in group(rows)[(t, p)]])
                cross.append({"topology": t, "policy": p, "recall": s["recall"]["median"], "recall_service": svc["median"],
                              "requests": s["requests"]["median"], "ids": s["ids"]["median"], "zeek": s["zeek"]["median"],
                              "waf": s["waf"]["median"], "cpu_ms": s["cpu_ms"]["median"] if s["cpu_ms"] else None,
                              "front_recall_ids": pareto(stat, t, "recall", "ids")[p]["front"]})
    if cross:
        _write_csv(os.path.join(res_dir, "crossover.csv"), cross)

    # Historical (tool thuc te) so voi greedy/default: boi so footprint, ca ban cat budget lan ban chay het.
    var = load_rows(out_dir, dev, variants=True)
    if var:
        _write_csv(os.path.join(res_dir, "variants.csv"), var)
    hist = {t: ("budget", {m: stat[(t, "auto_recon_historical")][m]["median"] for m in ("recall",) + NOISE})
            for t in topos if (t, "auto_recon_historical") in stat}
    noise = []
    for t in topos:
        refs = [("auto_recon_historical", "budget", hist[t][1])] if t in hist else []
        refs += [(r["policy"], r["variant"], {m: r[m] for m in ("recall",) + NOISE})
                 for r in var if r["topology"] == t and r["policy"] == "auto_recon_historical"]
        for hp, hv, h in refs:
            for base in ("greedy_static_yield", "fixed_default"):
                if (t, base) not in stat: continue
                b = {m: stat[(t, base)][m]["median"] for m in ("recall",) + NOISE}
                noise.append({"topology": t, "historical": hv, "baseline": base,
                              "recall_hist": h["recall"], "recall_base": b["recall"],
                              **{f"x_{m}": (h[m] / b[m]) if b[m] else None for m in NOISE},
                              **{f"{m}_hist": h[m] for m in NOISE}, **{f"{m}_base": b[m] for m in NOISE}})
    if noise:
        _write_csv(os.path.join(res_dir, "historical_noise.csv"), noise)
    return rows, stat, topos, cross, var, noise

def fmt(d, ratio):
    if not d:
        return "-"
    f = (lambda v: f"{v:.2f}") if ratio else (lambda v: f"{v:g}")
    return f"{f(d['median'])} [{f(d['q1'])}–{f(d['q3'])}]"

if __name__ == "__main__":
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "out")
    res_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "results")
    rows, stat, topos, cross, var, noise = main(out_dir, res_dir)
    print(f"{len(rows)} run, topology: {topos} -> {res_dir}")
    for m in ("recall", "requests", "ids", "zeek", "waf", "cov@25", "cov@50", "cov@100", "cpu_ms", "mem_mb", "dup_rate", "dup_rate_noretry"):
        print(f"\n== {m}: median [IQR] ==")
        print(f"{'policy':20s} " + " ".join(f"{t:>20s}" for t in topos))
        for p in ORDER:
            print(f"{p:20s} " + " ".join(f"{fmt(stat.get((t, p), {}).get(m), m.startswith(('recall', 'precision', 'cov', 'dup'))):>20s}" for t in topos))
    print("\n== bootstrap 95% CI cua median (recall | ids) ==")
    for p in ORDER:
        cells = []
        for t in topos:
            s = stat.get((t, p))
            cells.append("-" if not s else f"{s['recall']['ci95_lo']:.2f}–{s['recall']['ci95_hi']:.2f} | {s['ids']['ci95_lo']:g}–{s['ids']['ci95_hi']:g}")
        print(f"{p:20s} " + " ".join(f"{c:>20s}" for c in cells))
    for t in topos:
        for b, c in PARETO_PAIRS:
            par = pareto(stat, t, b, c)
            if not par: continue
            front = sorted((p for p in par if par[p]["front"]), key=lambda p: par[p]["cost"])
            print(f"\n[{t}] Pareto ({b} max, {c} min): front = " + ", ".join(f"{p}({par[p]['benefit']:.2f},{par[p]['cost']:g})" for p in front))
            for p in ORDER:
                if p in par and not par[p]["front"]:
                    print(f"   bi troi: {p}({par[p]['benefit']:.2f},{par[p]['cost']:g}) <- {par[p]['dominated_by']}")
    if cross:
        print("\n== cross-over greedy vs fixed_default vs historical ==")
        for c in cross:
            print(f"  {c['topology']} {c['policy']:22s} recall={c['recall']:.3f} service={c['recall_service']:.2f} req={c['requests']:g} ids={c['ids']:g} zeek={c['zeek']:g} waf={c['waf']:g} cpu_ms={c['cpu_ms']} front(recall,ids)={c['front_recall_ids']}")
    if var:
        print("\n== run phu (variant, khong vao dataset chinh) ==")
        for r in var:
            print(f"  {r['topology']} {r['policy']} [{r['variant']}] recall={r['recall']:.3f} P={r['precision']:.3f} req={r['requests']} ids={r['ids']} zeek={r['zeek']} waf={r['waf']} cpu_ms={r['cpu_ms']} mem_mb={r['mem_mb']} dup={r['dup_rate']} stop={r['stop_reason']}")
    if noise:
        print("\n== historical / baseline (boi so footprint, median) ==")
        for n in noise:
            xs = " ".join(f"{m}x{n['x_'+m]:.2f}" if n['x_'+m] is not None else f"{m}x-" for m in NOISE)
            print(f"  {n['topology']} hist[{n['historical']}] vs {n['baseline']:20s} recall {n['recall_hist']:.3f} vs {n['recall_base']:.3f} | {xs}")
