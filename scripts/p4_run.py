"""P4 tren range-v2: dung bien the (tXX, seed), oracle GT (chinh + relaxed + waf_protected), do phu route Q6,
[chay het thu vien action (fixed_all), do chi phi thuc tung action, cham recall kha dat], [test tien to fixed], don sach.

    python scripts/p4_run.py gt  t01:1 t01:2 ...          # chi GT
    python scripts/p4_run.py lib t01:1 ... [--prefix]     # GT + chay het thu vien (+ test tien to)
Ket qua: exports/p4/<tXX>-s<N>/{gt.json, gt_relaxed.json, gt_audit.jsonl, coverage_oracle.json,
         lib_log.jsonl, lib_result.json, prefix.json}; tong hop exports/p4/variants.json
C: < 6 GB -> DUNG.
"""
import json, os, shutil, sys, time
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from v2 import generate as gen  # noqa: E402
from v2 import coverage as COV  # noqa: E402
from v2.gt import routes as R  # noqa: E402
from v2.gt.routes import pattern_regex, normalize_route  # noqa: E402
import pilot_v2 as PV  # noqa: E402
import gt_oracle  # noqa: E402
from reconf.lib import library as L, runner as RN, score as SC  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")
PROBER_IP = "10.10.250.7"
MIN_FREE_C_GB = 6
B_INF = 10 ** 9


def sh(args, check=True, **kw):
    return PV.sh(args, check=check, **kw)


def wait_healthy(m, t0, timeout=900):
    """Thoi diem healthy cua TUNG endpoint (giay tu compose up) + job seed WordPress exit 0."""
    pending = {(e["fqdn"], e["port"], e["scheme"]) for e in m["endpoints"]}
    first, seeds = {}, [s["container"] for s in m["sidecars"] if s["kind"] == "wp_seed"]
    while time.monotonic() - t0 < timeout:
        for fq, port, scheme in sorted(pending):
            st = PV.http_status(fq, port, "/", scheme)
            if st is not None and st not in (502, 503, 504):
                pending.discard((fq, port, scheme))
                first[f"{scheme}://{fq}:{port}"] = round(time.monotonic() - t0, 1)
        done = True
        for c in seeds:
            state = sh(["docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", c], check=False).stdout.split()
            if state[:1] != ["exited"]:
                done = False
            elif state[1] != "0":
                raise RuntimeError(f"{c} exit {state[1]}")
        if not pending and done:
            return first
        time.sleep(1)
    raise RuntimeError(f"khong healthy sau {timeout}s: con {sorted(pending)}")


def coverage_q6(m, gt, out, start, until):
    """Q6: mau so = route endpoint GT chinh (da chuan hoa); tu so = route oracle cham (log proxy + Zeek + log app)."""
    origins = [R.origin_key(o) for o in R.origins(m)]
    recs = PV.collect_records(m, out, start, until)
    touched = COV.touched_set(recs, origins)
    pats = defaultdict(set)
    sample = {}
    for f in gt["facts"]:
        if f["type"] == "endpoint":
            a = f["attributes"]
            pats[a["origin"]].add(a["route"])
            sample[(a["origin"], a["route"])] = a["sample_path"]
    got = defaultdict(set)
    for meth, o, r in touched:
        if meth == "GET":
            got[o].add(r)
    miss = []
    raw = defaultdict(set)
    for meth, scheme, host, port, target in recs:
        raw[target].add(f"{scheme}://{host}:{port}")
    total = covered = 0
    for o, routes in pats.items():
        for r in sorted(routes):
            total += 1
            rx = pattern_regex(r)
            if any(rx.match(x) for x in got.get(o, ())):
                covered += 1
                continue
            sp = sample.get((o, r))
            seen_at = sorted(raw.get(sp, set()))
            reason = ("chuan_hoa_khong_khop" if o in seen_at else
                      "log_ghi_origin_khac:" + ",".join(seen_at) if seen_at else "khong_co_dong_log")
            miss.append({"origin": o, "route": r, "sample_path": sp, "reason": reason,
                         "normalized_sample": normalize_route(sp) if sp else None})
    return {"covered": covered, "total": total, "ratio": round(covered / total, 4) if total else None,
            "missed": miss}


def variant_row(m):
    s = gen.summary(m)
    tls = sorted({e["fqdn"] for e in m["endpoints"] if e["scheme"] == "https"})
    return {"apps": s["apps"], "app_list": s["app_list"], "hosts_vhosts": s["hosts_vhosts"],
            "nonstandard_ports": s["nonstandard_ports"], "tls_hosts": tls, "front_ips": s["front_ips"],
            "position": sorted(list(x) for x in gen.position_vector(m)), "draw": m["draw"]}


def run_library(out, m, edir, prefix=False):
    roe = m["roe"]
    res = {}
    work = os.path.join(out, "attack")
    with RN.Lab(ROOT, out, m, work) as lab:
        res["attacker_routes"] = lab.routes().strip().splitlines()
        res["attacker_no_default_route"] = "default" not in "\n".join(res["attacker_routes"])
        st = L.State(m["domain"], m["dns"]["ip"], roe["allow_cidrs"])
        logp = os.path.join(edir, "lib_log.jsonl")
        if os.path.exists(logp):
            os.remove(logp)
        t0 = time.monotonic()
        log, spent, stop = RN.run_policy(lab, st, m, B_INF, "fixed", log_path=logp)
        res["wall_s"] = round(time.monotonic() - t0, 1)
        res["stop"] = stop
        ex = [e for e in log if e["decision"] == "ok"]
        res["C_lib_actual"] = sum(e["actual"] for e in ex)
        res["C_lib_cmax"] = sum(e["c_max"] for e in ex)
        res["n_invocations"] = len(ex)
        per = defaultdict(lambda: {"n": 0, "actual": 0, "c_max": 0, "max_ratio": 0.0, "violations": 0,
                                   "wall": [], "first": None})
        for e in ex:
            p = per[e["action"]]
            p["n"] += 1
            p["actual"] += e["actual"]
            p["c_max"] += e["c_max"]
            p["max_ratio"] = max(p["max_ratio"], e["target_units"] / e["c_max"] if e["c_max"] else 0)
            p["violations"] += int(e["target_units"] > e["c_max"])
            p["wall"].append(e["wall_s"])
            if p["first"] is None:
                p["first"] = {"target": e["target"], "c_max": e["c_max"], "target_units": e["target_units"],
                              "measure": e["measure"], "client_sent": e["client_sent"]}
        for p in per.values():
            w = sorted(p.pop("wall"))
            p["wall_median_s"] = w[len(w) // 2]
            p["wall_total_s"] = round(sum(w), 1)
        res["per_action"] = {a: per[a] for a in L.ORDER if a in per}
        res["not_run"] = [a for a in L.ORDER if a not in per]
        gt = json.load(open(os.path.join(out, "gt.json"), encoding="utf-8"))
        rel = json.load(open(os.path.join(out, "gt_relaxed.json"), encoding="utf-8"))
        res["recall_main"], _, _ = SC.recall(gt, st.facts)
        res["recall_relaxed"], _, _ = SC.recall(rel, st.facts)
        res["unreachable_main"] = SC.unreachable(gt, st.facts, st)
        res["attacker_facts"] = dict(Counter(t for t, _ in st.facts))
        with open(os.path.join(edir, "attacker_facts.json"), "w", encoding="utf-8") as fh:
            json.dump([{"type": k[0], "value": k[1], "step": v["step"], "action": v["action"], "attrs": v["attrs"]}
                       for k, v in sorted(st.facts.items())], fh, default=list)
        if prefix:
            res["prefix"] = prefix_test(lab, m, log, edir)
    return res


def prefix_test(lab, m, full_log, edir):
    """fixed o B nho: chuoi action = tien to cua log B_max, fact = hop fact tien to tuong ung."""
    ex_full = [e for e in full_log if e["decision"] == "ok"]
    c_lib = sum(e["actual"] for e in ex_full)
    out = []
    for frac in (0.2, 0.05):
        b = int(c_lib * frac)
        st = L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"])
        log, spent, stop = RN.run_policy(lab, st, m, b, "fixed")
        ex = [e for e in log if e["decision"] == "ok"]
        k = len(ex)
        seq_ok = [(e["action"], e["target"]) for e in ex] == [(e["action"], e["target"]) for e in ex_full[:k]]
        pref_facts = set()
        for e in ex_full[:k]:
            pref_facts |= {tuple(x) for x in e["new_facts"]}
        got = set(st.facts)
        out.append({"B": b, "frac": frac, "executed": k, "spent": spent, "stop": stop, "sequence_is_prefix": seq_ok,
                    "facts_equal": got == pref_facts, "n_facts": len(got), "n_prefix_facts": len(pref_facts),
                    "only_small": sorted(map(list, got - pref_facts))[:20],
                    "only_prefix": sorted(map(list, pref_facts - got))[:20]})
    with open(os.path.join(edir, "prefix.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    return out


def one(tid, seed, lib=False, prefix=False):
    res = {"template": tid, "seed": seed, "free_c_gb_before": PV.free_c_gb()}
    if res["free_c_gb_before"] < MIN_FREE_C_GB:
        res["status"] = f"DUNG: C: con {res['free_c_gb_before']} GB"
        return res
    out, m, h = gen.build(tid, seed)
    res["manifest_sha256"] = h
    res["variant"] = variant_row(m)
    edir = os.path.join(EXP, f"{tid}-s{seed}")
    os.makedirs(edir, exist_ok=True)
    cf = os.path.join(out, "docker-compose.yml")
    try:
        t0 = time.monotonic()
        sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"])
        sh(["docker", "run", "-d", "--name", "v2_prober", "-v", os.path.join(ROOT, "scripts") + ":/w:ro",
            "--network", "range_net", "--ip", PROBER_IP, "--dns", m["dns"]["ip"], RN.PYIMG, "sleep", "infinity"])
        res["health_first_s"] = wait_healthy(m, t0)
        res["startup_s"] = round(time.monotonic() - t0, 1)
        time.sleep(30)
        mem = PV.stats(cf)
        res["ram_mib_total"] = round(sum(mem.values()), 1)
        res["ram_mib"] = mem
        res["no_default_route"] = "default" not in sh(["docker", "exec", "v2_prober", "ip", "route"]).stdout
        sh(["docker", "rm", "-f", "v2_prober"], check=False)
        mark0 = PV.log_marks(out)
        gt, audit_path = gt_oracle.run(out)
        time.sleep(15)
        mark1 = PV.log_marks(out)
        rel = json.load(open(os.path.join(out, "gt_relaxed.json"), encoding="utf-8"))
        res["gt_counts"] = gt["counts"]
        res["gt_relaxed_counts"] = rel["counts"]
        res["relaxed_added"] = rel["relaxed_added"]
        res["waf_protected"] = gt["waf_protected"]["counts"]
        res["oracle"] = gt["oracle"]
        cov = coverage_q6(m, gt, out, mark0, mark1)
        res["coverage_oracle"] = {k: cov[k] for k in ("covered", "total", "ratio")}
        res["coverage_missed"] = cov["missed"]
        for f in ("gt.json", "gt_relaxed.json", "gt_audit.jsonl"):
            shutil.copy(os.path.join(out, f), edir)
        with open(os.path.join(edir, "coverage_oracle.json"), "w", encoding="utf-8") as fh:
            json.dump(cov, fh, indent=1)
        if lib:
            r = run_library(out, m, edir, prefix=prefix)
            res["library"] = r
            with open(os.path.join(edir, "lib_result.json"), "w", encoding="utf-8") as fh:
                json.dump(r, fh, indent=1, default=list)
        res["status"] = "ok"
    except Exception as ex:  # noqa: BLE001
        import traceback
        res["status"] = "error"
        res["error"] = traceback.format_exc()[-2500:] + (getattr(ex, "stderr", "") or "")[-800:]
    finally:
        rc = {}
        for c in [h["container"] for h in m["hosts"]]:
            x = sh(["docker", "inspect", "-f", "{{.RestartCount}}", c], check=False).stdout.strip()
            if x.isdigit() and int(x):
                rc[c] = int(x)
        res["restarts"] = rc                     # Juice Shop restart: on-failure (ro ri bo nho duoi tai quet)
        sh(["docker", "rm", "-f", "v2_prober", gt_oracle.NAME, RN.ATTACKER, RN.SNIFFER], check=False)
        sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)
        left = sh(["docker", "ps", "-a", "--filter", "name=v2_", "-q"]).stdout.split()
        nets = sh(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.split()
        res["clean"] = not left and gen.NETWORK_NAME not in nets and gen.BACKEND_NAME not in nets
        res["free_c_gb_after"] = PV.free_c_gb()
    return res


def main():
    mode = sys.argv[1]
    args = [a for a in sys.argv[2:] if not a.startswith("--")]
    prefix = "--prefix" in sys.argv
    pairs = [(a.split(":")[0], int(a.split(":")[1])) for a in args]
    os.makedirs(EXP, exist_ok=True)
    path = os.path.join(EXP, "variants.json")
    allres = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else []
    for tid, seed in pairs:
        print(f"== {tid} s{seed} ({mode})", flush=True)
        r = one(tid, seed, lib=(mode == "lib"), prefix=prefix and (tid, seed) == ("t01", 1))
        brief = {k: r.get(k) for k in ("status", "startup_s", "ram_mib_total", "no_default_route", "clean", "gt_counts",
                                       "relaxed_added", "waf_protected", "coverage_oracle", "restarts", "error")}
        if r.get("library"):
            lb = r["library"]
            brief["lib"] = {k: lb.get(k) for k in ("C_lib_actual", "C_lib_cmax", "n_invocations", "wall_s", "not_run")}
            brief["lib"]["macro_main"] = lb["recall_main"]["macro"]
            brief["lib"]["macro_relaxed"] = lb["recall_relaxed"]["macro"]
            brief["lib"]["violations"] = {a: p["violations"] for a, p in lb["per_action"].items() if p["violations"]}
        print(json.dumps(brief, default=str), flush=True)
        allres = [x for x in allres if (x["template"], x["seed"]) != (tid, seed)] + [r]
        with open(path + ".tmp", "w", encoding="utf-8") as fh:      # ghi nguyen tu: khong de file rong khi loi
            json.dump(sorted(allres, key=lambda x: (x["template"], x["seed"])), fh, indent=1, default=list)
        os.replace(path + ".tmp", path)
        if r["status"].startswith("DUNG"):
            break


if __name__ == "__main__":
    main()
