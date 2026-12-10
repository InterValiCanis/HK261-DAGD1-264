"""Tong hop P4 -> exports/p4/summary.json + bang markdown exports/p4/summary.md (doc tu exports/p4/*)."""
import glob, itertools, json, math, os, statistics, sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from v2 import generate as gen  # noqa: E402
from reconf.lib import library as L, resources as RS, score as SC, storage as ST  # noqa: E402
from reconf.lib.slot import Slot  # noqa: E402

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


def budget_time(log, B):
    """Thoi gian (s) chinh sach fixed (thu tu chuan) de tieu ngan sach B tren log B_max: tong wall cac action truoc
    action dau tien co C + c_max > B (cung quy tac dung cua recall_at_budget)."""
    spent, wall = 0, 0.0
    for e in log:
        if e["decision"] != "ok":
            continue
        if spent + e["c_max"] > B:
            break
        spent += e["actual"]
        wall += e["wall_s"]
    return wall


def p7_estimate(rows, grid, canaries=("t01-s1", "t04-s1"), variants=20, reps=2, fixed_policies=4, budget_policies=8,
                suricata_boot_s=30):
    """Uoc tinh gio may P7 o R = RATE_LIMIT tu so do that cua cac run thu vien:
    1 run = boot (compose up -> healthy) + 30 s on dinh + thoi gian chinh sach o B + don (compose down)
            + suricata_boot_s neu run do khong bat Suricata (mode ceiling; P7 chay day du cam bien).
    Chien dich = variants x reps x (fixed_policies chinh sach co dinh x 1 run o B_max
                                    + budget_policies chinh sach doc ngan sach x 1 run rieng o MOI muc B cua luoi).
    Mac dinh 20 x 2 x (4 x 1 + 8 x 4) = 1 440 run.
    Gia dinh: chinh sach o muc B co cung bac thoi gian voi tien to fixed tieu het B (tran toc do R -> thoi gian ~ chi phi);
    doi chieu can duoi B/R."""
    out = {"rate_limit": L.RATE_LIMIT, "grid": grid, "per_canary": {}, "assumption": p7_estimate.__doc__,
           "variants": variants, "reps": reps, "fixed_policies": fixed_policies, "budget_policies": budget_policies,
           "suricata_boot_s": suricata_boot_s}
    by_pair = {f"{r['template']}-s{r['seed']}": r for r in rows}
    per_b = defaultdict(list)
    for c in canaries:
        r = by_pair.get(c)
        if not r or not r.get("library") or r["library"].get("rate_limit") != L.RATE_LIMIT:
            out["per_canary"][c] = "thieu run hop le o R hien tai"
            continue
        log = [json.loads(x) for x in open(os.path.join(ROOT, r.get("export_dir") or f"exports/p4/{c}", "lib_log.jsonl"),
                                           encoding="utf-8")]
        sur = 0 if (r.get("sensors") or {}).get("suricata", r.get("mode", "full") == "full") else suricata_boot_s
        ov = r["startup_s"] + 30 + (r.get("teardown_s") or 10) + sur
        pc = {"mode": r.get("mode", "full"), "boot_settle_teardown_s": round(ov, 1), "suricata_added_s": sur,
              "lib_wall_s": r["library"]["wall_s"], "C_lib": r["library"]["C_lib_actual"], "run_s_by_B": {}}
        for b in grid:
            t = budget_time(log, b)
            pc["run_s_by_B"][b] = round(ov + t, 1)
            per_b[b].append(ov + t)
        out["per_canary"][c] = pc
    if not per_b:
        return out
    bmax = max(grid)

    def campaign(f):
        per_rep = fixed_policies * f(per_b[bmax]) + budget_policies * sum(f(per_b[b]) for b in grid)
        return variants * reps * per_rep
    runs = variants * reps * (fixed_policies + budget_policies * len(grid))
    total = campaign(statistics.mean)
    out.update({"run_s_mean_by_B": {b: round(statistics.mean(v), 1) for b, v in per_b.items()},
                "lower_bound_policy_s_by_B": {b: round(b / L.RATE_LIMIT, 1) for b in grid},
                "runs": runs, "total_s": round(total), "total_h": round(total / 3600, 1),
                "range_h": [round(campaign(min) / 3600, 1), round(campaign(max) / 3600, 1)]})
    return out


def type_metrics(v):
    """Bang tung loai day du (FP, precision, K_eff, micro, U_alpha) cho bien the v tu file export; None neu thieu."""
    e = os.path.join(EXP, v)
    try:
        gt = json.load(open(os.path.join(e, "gt.json"), encoding="utf-8"))
        facts = json.load(open(os.path.join(e, "attacker_facts.json"), encoding="utf-8"))
    except OSError:
        return None
    return SC.recall(gt, {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in facts})[0]


def footprint_validity_md(root=EXP):
    """Run co buoc nhay dong ho thuc (run_manifest.clock_steps, |delta| >= 50 ms): HOP LE cho recall/tran, KHONG HOP LE
    cho dau vet (Suricata/Zeek dung dong ho thuc; loi do, phai chay lai)."""
    rows = []
    for mp in sorted(glob.glob(os.path.join(root, "**", "run_manifest.json"), recursive=True)):
        man = load(mp)
        if "clock_steps" not in man and "clock_steps" not in (man.get("rate_net") or {}):
            continue
        steps = man.get("clock_steps", (man.get("rate_net") or {}).get("clock_steps")) or []
        rel = os.path.relpath(os.path.dirname(mp), root).replace(os.sep, "/")
        rows.append(f"| {rel} | {len(steps)} | {', '.join(str(x['step_ms']) for x in steps[:5])} | "
                    f"{'hop le' if not steps else 'KHONG HOP LE (loi do dong ho, chay lai)'} | hop le |")
    md = ["", "## Dau vet theo run: buoc nhay dong ho (clock_steps)", "",
          "Run co buoc nhay dong ho thuc >= 50 ms: hop le cho recall/tran, KHONG hop le cho dau vet (do lai).", "",
          "| run | so buoc nhay | delta (ms) | dau vet | recall/tran |", "|---|---|---|---|---|"]
    return md + (rows or ["| (chua co run nao ghi clock_steps) | | | | |"])


def inventory_md():
    """Hach toan MOI run da khoi dong (P8): ti le loai theo (chinh sach, topology), > 5 % -> CANH BAO."""
    from reconf.lib import inventory as INV
    p = os.path.join(EXP, "run_inventory.jsonl")
    if not os.path.exists(p):
        return []
    rows = INV.summarize(p)
    INV.write_csv(rows, os.path.join(EXP, "run_inventory_summary.csv"))
    md = ["", "## Hach toan run (run_inventory.jsonl)", "",
          "Moi run da khoi dong, ke ca loi/OOM/invalid/bo do. Run truoc P8 nap nguoc tu variants*.json/reruns.json; "
          "run cu bi ghi de trong variants.json truoc P8 khong khoi phuc duoc.", "",
          "| chinh sach | topology | khoi dong | ok | loai | ti le loai | theo trang thai | canh bao |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {r['policy']} | {r['topology']} | {r['started']} | {r['ok']} | {r['discarded']} | "
                  f"{r['discard_rate']:.1%} | {json.dumps(r['by_status'])} | {'CANH BAO > 5 %' if r['warn'] else ''} |")
    return md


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
            gh.append({"seed": r["seed"], "expose": h["expose"], "ghost_ram_mib": ram.get(Slot(r.get("slot", 0)).c("news")),
                       "mysql_ram_mib": ram.get(Slot(r.get("slot", 0)).c("db_news")), "healthy_s": max(hs) if hs else None,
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
        measured = [f"{r['template']}-s{r['seed']}" for r in rows
                    if (r.get("library") or {}).get("rate_limit") == L.RATE_LIMIT]
        out["ev"]["P7"] = p7_estimate(rows, grid, canaries=measured)
        p7 = out["ev"]["P7"]
        md += ["", f"## EV5 + uoc tinh P7 (R = {L.RATE_LIMIT} don vi/s)", "",
               f"- min C_lib = {cmin}; B_max <= C_lib/5 -> luoi B = {grid}"]
        for c, pc in p7["per_canary"].items():
            md.append(f"- {c}: " + (pc if isinstance(pc, str) else
                      f"boot+on dinh+don {pc['boot_settle_teardown_s']} s (Suricata +{pc['suricata_added_s']} s); "
                      f"run theo B: {pc['run_s_by_B']}"))
        if "total_h" in p7:
            md.append(f"- 1 run trung binh theo B (s): {p7['run_s_mean_by_B']}; can duoi chinh sach B/R: "
                      f"{p7['lower_bound_policy_s_by_B']}")
            md.append(f"- chien dich: {p7['variants']} bien the x {p7['reps']} lan lap x ({p7['fixed_policies']} chinh sach "
                      f"co dinh x 1 o B_max + {p7['budget_policies']} chinh sach doc ngan sach x {len(grid)} muc B) = "
                      f"{p7['runs']} run (moi run da gom ~{p7['suricata_boot_s']} s khoi dong Suricata neu run do khong co); "
                      f"TONG ~{p7['total_h']} gio may (khoang {p7['range_h'][0]}-{p7['range_h'][1]} gio theo bien the "
                      f"nho/lon)")
    # ---------------------------------------------------------------- 8 bien the do tran (P4 R = 40) + nhan truot
    dpath = os.path.join(EXP, "diag", "diag_ceiling.json")
    if os.path.exists(dpath):
        dg = load(dpath)["variants"]
        by_pair = {f"{r['template']}-s{r['seed']}": r for r in rows}
        labs = ("M1", "M2", "M3", "M4", "U1", "U2", "U3", "unclassified")
        tot = defaultdict(Counter)
        tab = []
        thr_w, thr_n = L.rate_threshold("cd_generic"), L.rate_threshold(L.NUCLEI_RATE_ACTIONS[0])
        md += ["", f"## Tran thu vien 8 bien the (R = {L.RATE_LIMIT}) va nhan muc truot", "",
               f"Nguong kiem toc do THUC (max cua so truot 1 s, phia mang, sniffer dau thoi gian kernel): action worker "
               f"<= R+1 = {thr_w} (bucket {L.WORKER_BURST} token); action Nuclei ({', '.join(L.NUCLEI_RATE_ACTIONS)}) "
               f"<= 2R+1 = {thr_n} - NGOAI LE DA KHAI BAO: -rl cua Nuclei la cua so co dinh, dinh tuc thoi toi 2R.", "",
               "| bien the | mode | macro chinh | macro relaxed | " + " | ".join(TYPES) +
               " | nhan truot (M1/M2/M3/khac) | C_lib | wall thu vien s | worker max/s | Nuclei max/s | rate_verified "
               "| restart |", "|" + "---|" * (len(TYPES) + 11)]
        notes = []
        for v in sorted(dg):
            d, r = dg[v], by_pair.get(v, {})
            lb = r.get("library") or {}
            pt = d["recall_main"]["per_type"]
            lt = d.get("labels_table") or {}
            for t, c in lt.items():
                tot[t].update(c)
            lsum = Counter()
            for c in lt.values():
                lsum.update(c)
            other = sum(n for k, n in lsum.items() if k not in ("M1", "M2", "M3"))
            ro = r.get("rate_recheck") or lb.get("rate_observed") or {}
            row = {"pair": v, "mode": r.get("mode", "full"), "macro": d["recall_main"]["macro"],
                   "macro_relaxed": (lb.get("recall_relaxed") or {}).get("macro"),
                   "per_type": pt, "per_type_relaxed": (lb.get("recall_relaxed") or {}).get("per_type"),
                   "labels_by_type": lt, "labels_total": dict(lsum),
                   "C_lib": lb.get("C_lib_actual"), "wall_s": lb.get("wall_s"),
                   "worker_net_max_1s": ro.get("worker_net_max_1s"), "nuclei_net_max_1s": ro.get("nuclei_net_max_1s"),
                   "rate_verified": r.get("rate_verified"), "rate_status": r.get("rate_status"),
                   "ceiling_check": r.get("ceiling_check"), "restarts": r.get("restarts")}
            tab.append(row)
            if r.get("rate_note"):
                notes.append(f"- **{v}**: {r.get('rate_status')} (rate_verified = false) - {r['rate_note']}. "
                             f"Ban luu tru: `{r.get('archive')}`.")
            md.append(f"| {v} | {row['mode']} | {row['macro']} | {row['macro_relaxed']} | " +
                      " | ".join(f"{pt[t]['found']}/{pt[t]['total']}" for t in TYPES) +
                      f" | {lsum.get('M1', 0)}/{lsum.get('M2', 0)}/{lsum.get('M3', 0)}/{other} | {row['C_lib']} | "
                      f"{row['wall_s']} | {row['worker_net_max_1s']} | {row['nuclei_net_max_1s']} | "
                      f"{row['rate_verified']} | {sum((row['restarts'] or {}).values())} |")
        md += [""] + notes
        md += ["", "### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha", "",
               "Tinh lai bang harness tu gt.json + attacker_facts.json cua tung bien the (run cu chua luu FP). FP = fact "
               "attacker KHONG khop muc GT nao; GT khong liet ke moi duong dan co that nen FP endpoint gom ca duong dan "
               "ton tai nhung ngoai GT.", ""]
        for row in tab:
            full = type_metrics(row["pair"])
            if full:
                row["metrics"] = {k: full[k] for k in ("K_eff", "macro", "micro", "U", "fp_empty_types")}
                row["metrics"]["per_type"] = full["per_type"]
                md += [f"**{row['pair']}**", ""] + SC.type_table_md(full) + [""]
        md += ["", "### Tran theo loai fact - GT relaxed", "",
               "| bien the | " + " | ".join(TYPES) + " |", "|" + "---|" * (len(TYPES) + 1)]
        for row in tab:
            pr = row["per_type_relaxed"] or {}
            md.append(f"| {row['pair']} | " + " | ".join(
                f"{pr[t]['found']}/{pr[t]['total']}" if t in pr else "-" for t in TYPES) + " |")
        md += ["", "### Nhan truot theo loai fact, tung bien the", "",
               "| bien the | loai | " + " | ".join(labs) + " |", "|" + "---|" * (len(labs) + 2)]
        for row in tab:
            for t in TYPES:
                c = (row["labels_by_type"] or {}).get(t) or {}
                if sum(c.values()):
                    md.append(f"| {row['pair']} | {t} | " + " | ".join(str(c.get(k, 0)) for k in labs) + " |")
        out["ceiling8"] = {"rows": tab, "labels_by_type_total": {t: dict(c) for t, c in tot.items()},
                           "macro_mean": round(statistics.mean(x["macro"] for x in tab), 4) if tab else None}
        md += ["", "### Nhan truot cong don theo loai fact (8 bien the)", "",
               "| loai | " + " | ".join(labs) + " | tong |", "|" + "---|" * (len(labs) + 2)]
        for t in TYPES:
            c = tot.get(t, Counter())
            md.append(f"| {t} | " + " | ".join(str(c.get(k, 0)) for k in labs) + f" | {sum(c.values())} |")
        allc = Counter()
        for c in tot.values():
            allc.update(c)
        md.append("| **tong** | " + " | ".join(str(allc.get(k, 0)) for k in labs) + f" | {sum(allc.values())} |")
    # ---------------------------------------------------------------- ban luu tru vs chay lai (canh nhau)
    arch = sorted(glob.glob(os.path.join(EXP, "archive", "*", "ARCHIVE.md")))
    if arch:
        rr = load(os.path.join(EXP, "reruns.json")) if os.path.exists(os.path.join(EXP, "reruns.json")) else []
        md += ["", "## Ban luu tru va ban chay lai (canh nhau)", "",
               "| ban | macro chinh | " + " | ".join(TYPES) + " | worker max/s | Nuclei max/s |",
               "|" + "---|" * (len(TYPES) + 4)]
        out["archive_vs_rerun"] = []
        for a in arch:
            ad = os.path.dirname(a)
            v = os.path.basename(ad).split("_")[0]
            lr = load(os.path.join(ad, "lib_result.json"))
            vr = load(os.path.join(ad, "variants_row.json"))
            cur = next((r for r in rows if f"{r['template']}-s{r['seed']}" == v), {})
            ro = cur.get("rate_recheck") or lr.get("rate_observed") or {}
            ent = [("luu tru " + os.path.basename(ad), lr, ro)]
            for x in rr:
                if f"{x['template']}-s{x['seed']}" == v:
                    ent.append(("chay lai " + os.path.basename(x.get("export_dir", "")), x["library"],
                                x["library"].get("rate_observed") or {}))
            for name, lb, ro in ent:
                pt = lb["recall_main"]["per_type"]
                md.append(f"| {name} | {lb['recall_main']['macro']} | " +
                          " | ".join(f"{pt[t]['found']}/{pt[t]['total']}" for t in TYPES) +
                          f" | {ro.get('worker_net_max_1s')} | {ro.get('nuclei_net_max_1s')} |")
                out["archive_vs_rerun"].append({"variant": v, "name": name, "macro": lb["recall_main"]["macro"],
                                                "worker_net_max_1s": ro.get("worker_net_max_1s"),
                                                "nuclei_net_max_1s": ro.get("nuclei_net_max_1s"),
                                                "manifest_sha256": vr.get("manifest_sha256")})
            if len(ent) == 1:
                md.append(f"| chay lai {v} | (chua chay: chi chay khi duoc yeu cau) |")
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

    ST.write_json_atomic(os.path.join(EXP, "action_dag.json"), L.dag())
    ST.write_text_atomic(os.path.join(EXP, "action_dag.dot"), L.dag_dot(L.dag()))
    ST.write_json_atomic(os.path.join(EXP, "summary.json"), out)
    md += footprint_validity_md()
    md += inventory_md()
    ST.write_text_atomic(os.path.join(EXP, "summary.md"), "\n".join(md) + "\n")
    print(json.dumps({"jaccard": out["jaccard"], "ev": {k: out["ev"].get(k) for k in ("EV5", "EV4_all", "campaign")},
                      "ghost": gh}, indent=1, default=list))


if __name__ == "__main__":
    main()
