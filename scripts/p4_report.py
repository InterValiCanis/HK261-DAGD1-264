"""Tong hop P4 -> exports/p4/summary.json + bang markdown exports/p4/summary.md (doc tu exports/p4/*)."""
import glob, itertools, json, math, os, statistics, sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from v2 import generate as gen  # noqa: E402
from reconf.lib import library as L, resources as RS, score as SC  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")
TYPES = SC.TYPES


def nice_floor(x):
    if x <= 0:
        return 0
    e = 10 ** math.floor(math.log10(x))
    for m in (5, 2.5, 2, 1):
        if m * e <= x:
            return int(m * e)
    return int(e)


def load(p):
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def facts_of(pair):
    p = os.path.join(EXP, pair, "attacker_facts.json")
    if not os.path.exists(p):
        return None
    return load(p)


def recall_at_budget(pair, B):
    """Mo phong chinh sach fixed (thu tu chuan) tren log B_max: dung o action dau tien co C + c_max > B."""
    log = [json.loads(ln) for ln in open(os.path.join(EXP, pair, "lib_log.jsonl"), encoding="utf-8")]
    spent, last, n = 0, -1, 0
    for e in log:
        if e["decision"] != "ok":
            continue
        if spent + e["c_max"] > B:
            break
        spent += e["actual"]
        last = e["i"]
        n += 1
    fl = facts_of(pair) or []
    facts = {(f["type"], f["value"]): {"attrs": f["attrs"]} for f in fl if f["step"] <= last}
    gt = load(os.path.join(EXP, pair, "gt.json"))
    r, _, _ = SC.recall(gt, facts)
    wall = sum(e["wall_s"] for e in log[:last + 1] if e["decision"] == "ok")
    return {"B": B, "executed": n, "spent": spent, "macro": r["macro"], "pooled": r["pooled"],
            "wall_s": round(wall, 1)}


def main():
    rows = load(os.path.join(EXP, "variants.json"))
    out = {"variants": [], "jaccard": {}, "q": {}, "actions": {}, "lib": [], "ev": {}}
    md = []
    # ---------------------------------------------------------------- bien the
    md.append("## 20 bien the\n\n| bien the | app | host/vhost | cong khong chuan | host TLS | RAM MiB | boot s | "
              "GT chinh (dom/ip/svc/tech/ep/exp) | GT relaxed ep | waf_protected | do phu oracle |\n|" + "---|" * 11)
    for r in rows:
        if r.get("status") != "ok":
            md.append(f"| {r['template']} s{r['seed']} | LOI: {r.get('status')} {str(r.get('error'))[-200:]} |")
            continue
        v = r["variant"]
        g = r["gt_counts"]
        row = {"pair": f"{r['template']}-s{r['seed']}", "apps": v["app_list"], "hosts_vhosts": v["hosts_vhosts"],
               "nonstandard_ports": v["nonstandard_ports"], "tls_hosts": len(v["tls_hosts"]),
               "ram_mib": r["ram_mib_total"], "boot_s": r["startup_s"], "gt": g, "gt_relaxed": r["gt_relaxed_counts"],
               "relaxed_added": r["relaxed_added"], "waf_protected": r["waf_protected"],
               "coverage_oracle": r["coverage_oracle"], "coverage_missed": r["coverage_missed"],
               "no_default_route": r["no_default_route"], "clean": r["clean"], "draw": v["draw"],
               "health_first_s": r.get("health_first_s"), "ram_detail": r.get("ram_mib"), "oracle": r["oracle"]}
        out["variants"].append(row)
        md.append(f"| {row['pair']} | {', '.join(a.replace('juice-shop', 'juice') for a in v['app_list'])} | "
                  f"{v['hosts_vhosts']} | {','.join(map(str, v['nonstandard_ports']))} | {len(v['tls_hosts'])} | "
                  f"{r['ram_mib_total']:.0f} | {r['startup_s']} | {'/'.join(str(g[t]) for t in TYPES)} | "
                  f"{r['gt_relaxed_counts']['endpoint']} (+{r['relaxed_added']}) | "
                  f"{sum(r['waf_protected'].values()) if r['waf_protected'] else 0} | "
                  f"{r['coverage_oracle']['covered']}/{r['coverage_oracle']['total']} |")
    # ---------------------------------------------------------------- Jaccard
    for t in ("t01", "t02", "t03", "t04"):
        vs = [gen.jaccard_tuples(gen.resolve(t, s)) for s in range(1, 6)]
        d = [1 - len(a & b) / len(a | b) for a, b in itertools.combinations(vs, 2)]
        out["jaccard"][t] = {"mean": round(statistics.mean(d), 3), "min": round(min(d), 3), "max": round(max(d), 3)}
    md.append("\n## Jaccard trung binh giua cac seed (tuple app, cong, scheme, sau_proxy)\n\n" +
              "\n".join(f"- {t}: {j['mean']} (min {j['min']}, max {j['max']})" for t, j in out["jaccard"].items()))
    # ---------------------------------------------------------------- Q5 Ghost
    gh = []
    for r in rows:
        if r.get("status") == "ok" and r["template"] == "t02":
            ram = r.get("ram_mib") or {}            # seed 1-2: dong dung lai (mat ram/health theo container)
            hf = r.get("health_first_s") or {}
            m = gen.resolve("t02", r["seed"])
            h = next(x for x in m["hosts"] if x["app"] == "ghost")
            names = [v["fqdn"] for v in h["vhosts"]] + [d["fqdn"] for d in h["dns"]]
            hs = [s for k, s in hf.items() if any(n in k for n in names)]
            gh.append({"seed": r["seed"], "expose": h["expose"], "ghost_ram_mib": ram.get("v2_news"),
                       "mysql_ram_mib": ram.get("v2_db_news"), "healthy_s": max(hs) if hs else None,
                       "startup_all_s": r.get("startup_s"), "ram_total_mib": r.get("ram_mib_total")})
    out["q"]["ghost_production"] = gh
    # ---------------------------------------------------------------- thu vien
    libs = [r for r in rows if r.get("status") == "ok" and r.get("library")]
    per_action = defaultdict(lambda: {"max_ratio": 0, "violations": 0, "wall_medians": [], "n": 0})
    for r in libs:
        lb = r["library"]
        pair = f"{r['template']}-s{r['seed']}"
        um = lb["unreachable_main"]
        out["lib"].append({"pair": pair, "C_lib_actual": lb["C_lib_actual"], "C_lib_cmax": lb["C_lib_cmax"],
                           "n_invocations": lb["n_invocations"], "wall_s": lb["wall_s"],
                           "recall_main": lb["recall_main"], "recall_relaxed": lb["recall_relaxed"],
                           "EV4_main": (lb["recall_main"]["macro"] or 0) >= 0.85,
                           "unreachable": {t: {"n": u["n"], "by_cause": u["by_cause"]} for t, u in um.items()},
                           "not_run": lb["not_run"], "attacker_no_default_route": lb["attacker_no_default_route"]})
        for a, x in lb["per_action"].items():
            pa = per_action[a]
            pa["max_ratio"] = max(pa["max_ratio"], x["max_ratio"])
            pa["violations"] += x["violations"]
            pa["wall_medians"].append(x["wall_median_s"])
            pa["n"] += x["n"]
            if pair in ("t01-s1", "t04-s1"):
                pa[pair] = x["first"]
    wl = RS.wordlists_manifest()["lists"]
    na = RS.nuclei_allowlist()["groups"]
    src = {"dns_brute_small": "dns_small", "dns_brute_large": "dns_large", "vhost_enum": "vhost",
           "ports_top1000": "ports_top1000", "cd_generic": "cd_generic", "cd_api": "cd_api", "cd_admin": "cd_admin",
           "cd_backup_config": "cd_backup_config"}
    for num, a, grp, tgt, pre, prod in L.SPEC:
        pa = per_action.get(a, {})
        w = src.get(a)
        out["actions"][a] = {
            "num": num, "group": grp, "target": tgt, "precondition": pre, "produces": prod,
            "wordlist": ({"source": wl[w]["source"], "n": wl[w]["n"], "sha256": wl[w]["sha256"]} if w else
                         {k: {"source": wl[k]["source"], "n": wl[k]["n"], "sha256": wl[k]["sha256"]}
                          for k in RS.TECH_LIST.values()} if a == "cd_tech_specific" else None),
            "nuclei_templates": (na["tech"]["templates"] if a == "nuclei_tech" else
                                 na["exposure"]["templates"] if a == "nuclei_exposure_info" else None),
            "max_ratio_all_runs": round(pa.get("max_ratio", 0), 4), "violations": pa.get("violations"),
            "invocations": pa.get("n"),
            "wall_median_s": round(statistics.median(pa["wall_medians"]), 3) if pa.get("wall_medians") else None,
            "t01-s1": pa.get("t01-s1"), "t04-s1": pa.get("t04-s1")}
    # ---------------------------------------------------------------- EV5
    if libs:
        cmin = min(x["C_lib_actual"] for x in out["lib"])
        bmax = nice_floor(cmin / 5)
        grid = [nice_floor(bmax / 8), nice_floor(bmax / 4), nice_floor(bmax / 2), bmax]
        out["ev"]["EV5"] = {"min_C_lib": cmin, "B_max_bound": cmin / 5, "grid": grid}
        out["ev"]["recall_at_B"] = {x["pair"]: [recall_at_budget(x["pair"], b) for b in grid] for x in out["lib"]}
        out["ev"]["EV4_all"] = all(x["EV4_main"] for x in out["lib"])
        # thoi gian chien dich: 4 dev x 5 seed x 2 lan lap x 12 chinh sach x 4 muc B
        per_b = defaultdict(list)
        for pair, lst in out["ev"]["recall_at_B"].items():
            for x in lst:
                per_b[x["B"]].append(x["wall_s"])
        boot = statistics.mean(v["boot_s"] + 30 for v in out["variants"])
        oracle = statistics.mean(v["oracle"].get("seconds", 60) if isinstance(v["oracle"], dict) else 60
                                 for v in out["variants"])
        run_mean = {b: statistics.mean(w) for b, w in per_b.items()}
        runs_per_variant = 2 * 12
        total = 20 * (boot + 60) + sum(20 * runs_per_variant * (run_mean[b] + 20) for b in grid)
        out["ev"]["campaign"] = {"variants": 20, "reps": 2, "policies": 12, "B_levels": grid,
                                 "boot_plus_gt_s": round(boot + 60, 1), "run_wall_mean_s_by_B": run_mean,
                                 "overhead_per_run_s": 20, "runs": 20 * runs_per_variant * len(grid),
                                 "total_h": round(total / 3600, 1),
                                 "assumption": "moi bien the boot 1 lan cho moi run cua no; run = tien to fixed theo "
                                               "thoi gian do duoc (chinh sach khac nhau thu tu nhung cung B -> cung "
                                               "bac thoi gian); +20 s/run cho reset trang thai + doi log"}
    # exposure bi loai theo tung bien the (doc gt_audit.jsonl) + DAG tien dieu kien
    drops = {}
    for d in sorted(glob.glob(os.path.join(EXP, "t0*-s*"))):
        ap = os.path.join(d, "gt_audit.jsonl")
        if not os.path.exists(ap):
            continue
        rows = [json.loads(l) for l in open(ap, encoding="utf-8") if l.strip()]
        drops[os.path.basename(d)] = [{k: r.get(k) for k in ("value", "reason", "front_verdict", "front_detail", "status")}
                                      for r in rows if r.get("kind") == "exposure" and r.get("action") == "drop"]
    out["exposure_drops"] = drops
    md += ["", "## Exposure bi loai", "| bien the | n | ly do |", "|---|---|---|"]
    for k, lst in drops.items():
        md.append(f"| {k} | {len(lst)} | " + "; ".join(f"{x['value']} ({x['reason']}, {x['front_detail']})" for x in lst) + " |")

    with open(os.path.join(EXP, "action_dag.json"), "w", encoding="utf-8") as fh:
        json.dump(L.dag(), fh, indent=1, default=list)
    with open(os.path.join(EXP, "action_dag.dot"), "w", encoding="utf-8") as fh:
        fh.write(L.dag_dot(L.dag()))
    with open(os.path.join(EXP, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, default=list)
    with open(os.path.join(EXP, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    print(json.dumps({"jaccard": out["jaccard"], "ev": {k: out["ev"].get(k) for k in ("EV5", "EV4_all", "campaign")},
                      "ghost": gh}, indent=1, default=list))


if __name__ == "__main__":
    main()
