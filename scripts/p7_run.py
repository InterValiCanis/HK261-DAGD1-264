"""P7 pilot: chay MOT chinh sach (notes/baselines_spec.md) o muc ngan sach B tren MOT bien the dev, tren lab that, voi
cung ha tang p4_run (dung topology, oracle GT, cam bien, Gateway ngan sach cung, cham Q3, hach toan, run_manifest).

    python scripts/p7_run.py <chinh sach> tXX:N [--B 5000] [--tables exports/p7/policy_tables.json] [--mode full]
                            [--slot k]

- Chinh sach tien to (passive_only, fixed_all, best_fixed_dev, workflow_reproduced): chay 1 lan o B_MAX roi CAT theo
  luoi B_GRID (ket qua o B = tien to cua run B_MAX: dung o muc dau tien Gateway se tu choi khi ngan sach la B).
- Chinh sach fill (8 con lai): chay RIENG tung B (--B bat buoc, thuoc B_GRID).
- Bang/chuoi dev (best_fixed_dev, greedy_static, ucb): LOTO theo topology tu --tables; oracle_fixed / dp_privileged:
  bang CUA CHINH bien the (can tren, doc GT - dac ta cho phep). linucb_cost_only: khoi dong lanh.
- random_fill / eps_greedy: seed = sha256("<bien the>|<B>") (tat dinh, doc lap may).
Held-out (t05, t06) bi tu choi cung.
Ket qua: exports/p7/runs/<bien the>/<chinh sach>[_B<b>]/{policy_log.jsonl, policy_audit.jsonl, policy_result.json,
         attacker_facts.json, attacker_relaxed.json, gt*.json, run_manifest.json}; hach toan exports/p7/runs/run_inventory.jsonl.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import p4_run as P4  # noqa: E402
from p7_policy_tables import B_GRID  # noqa: E402
from reconf.lib import hostenv as HE, inventory as INV, library as L, policies as P, runner as RN  # noqa: E402
from reconf.lib import score as SC, storage as ST  # noqa: E402
from reconf.gateway.audit import AuditLog  # noqa: E402

B_MAX = max(B_GRID)
HELD_OUT = {"t05", "t06", "n01"}
EXP7 = os.path.join(ROOT, "exports", "p7", "runs")
TABLES = os.path.join(ROOT, "exports", "p7", "policy_tables.json")


def relpath(p):
    try:
        return os.path.relpath(p, ROOT).replace(os.sep, "/")
    except ValueError:                                         # o dia khac (Windows): giu tuyet doi
        return p.replace(os.sep, "/")


SUPP_LABEL = "bổ sung sau pilot, SV duyệt 14/12 08:49"


def policy_seed(variant, b, k=0):
    """k = 0: seed pilot (sha256 "<bien the>|<B>"); k >= 1 (TASK 32c, seed them): sha256 "<bien the>|<B>|<k>"."""
    raw = f"{variant}|{b}" if not k else f"{variant}|{b}|{k}"
    return int(hashlib.sha256(raw.encode()).hexdigest()[:8], 16)


def is_prefix(name):
    return P.ALL_REGISTRY[name][1] == "prefix"


def make_policy(name, variant, b, tables, k=0):
    """-> {"kind": "fixed", "order", "policy"} | {"kind": "chooser", "chooser"}; + "describe" (ghi vao ket qua)."""
    if name not in P.ALL_REGISTRY:
        raise ValueError(f"chinh sach la: {name}")
    topo = variant.split("-")[0]
    if topo in HELD_OUT:
        raise ValueError(f"{variant}: held-out, pilot khong chay")
    loto = (tables.get("loto") or {}).get(topo)

    def need(x, what):
        if not x:
            raise ValueError(f"{name}/{variant}: thieu {what} trong bang chinh sach")
        return x

    fam, beh = P.ALL_REGISTRY[name]
    pol = "fixed" if beh == "prefix" else "fixed_fill"
    if fam == "fixed":
        order = {"passive_only": lambda: P.PASSIVE_ORDER, "fixed_all": lambda: list(L.ORDER),
                 "workflow_reproduced": lambda: P.WORKFLOW_ORDER,
                 "best_fixed_dev": lambda: need(loto, f"loto[{topo}]")["best_fixed_dev_order"],
                 "best_fixed_dev_fill": lambda: need(loto, f"loto[{topo}]")["best_fixed_dev_order"],
                 "oracle_fixed": lambda: need((tables.get("oracle_fixed") or {}).get(variant),
                                              f"oracle_fixed[{variant}]"),
                 **{p: (lambda p=p: P.PROFILE_ORDERS[p]) for p in P.PROFILE_ORDERS}}[name]()
        return {"kind": "fixed", "order": list(order), "policy": pol,
                "describe": {"name": name, "policy": pol, "order": list(order)}}
    if name == "random_fill":
        ch = P.RandomFill(policy_seed(variant, b, k))
    elif name == "eps_greedy":
        ch = P.EpsGreedy(policy_seed(variant, b, k))
    elif name == "greedy_static":
        ch = P.GreedyStatic(need(loto, f"loto[{topo}]")["greedy_static_Y"])
    elif name == "ucb":
        ch = P.UCB(r_max=need(loto, f"loto[{topo}]")["ucb_r_max"])
    elif name == "linucb_cost_only":
        ch = P.LinUCBCostOnly()
    else:                                                      # dp_privileged: tap knapsack cua chinh bien the o B
        dp = need((tables.get("dp_privileged") or {}).get(variant), f"dp_privileged[{variant}]")
        ch = P.Subset(need(dp.get(str(b)), f"dp_privileged[{variant}][{b}]")["items"])
    return {"kind": "chooser", "chooser": ch, "describe": ch.describe()}


def prefix_cut(log, b):
    """Run tien to o B_MAX -> run o B: dung o muc dau tien khong phai ok, hoac ok nhung spent_truoc + c_max > B
    (Gateway: C + c_max <= B). -> (k = so muc log giu, spent)."""
    spent = 0
    for e in log:
        if e["decision"] != "ok":
            return e["i"], spent
        before = e["spent_after"] - e["actual"]
        if before + e["c_max"] > b:
            return e["i"], spent
        spent = e["spent_after"]
    return len(log), spent


def facts_upto(facts, k):
    return {key: v for key, v in facts.items() if v["step"] < k}


def score_facts(gt, rel, facts, relaxed):
    main, _, _ = SC.recall(gt, facts, relaxed_facts=relaxed, mode="strict")
    rx, _, _ = SC.recall(rel, facts, relaxed_facts=relaxed, mode="relaxed")
    return {"macro_main": main["macro"], "macro_relaxed": rx["macro"]}


def cuts(log, st, gt, rel, grid):
    out = {}
    for b in grid:
        k, spent = prefix_cut(log, b)
        out[str(b)] = dict(score_facts(gt, rel, facts_upto(st.facts, k), facts_upto(st.relaxed_facts, k)),
                           k=k, spent=spent)
    return out


class StatsSampler:
    """TASK 32e: docker stats (CPU %, RAM) cua attacker + container lab, moi `period` s, trong suot lab song.
    Khong doi hanh vi worker (tien trinh doc rieng, chi goi docker stats)."""

    def __init__(self, names, period=5.0):
        self.names, self.period, self.rows, self._stop = list(names), period, [], threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        while not self._stop.is_set():
            t = time.time()
            r = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", *self.names],
                               capture_output=True, text=True)
            for line in r.stdout.splitlines():
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                self.rows.append({"t": round(t, 3), "name": d.get("Name"), "cpu": d.get("CPUPerc"),
                                  "mem": d.get("MemUsage"), "mem_pct": d.get("MemPerc")})
            self._stop.wait(max(0.0, self.period - (time.time() - t)))

    def start(self):
        self._t.start()
        return self

    def stop(self):
        self._stop.set()
        self._t.join(30)
        return self.rows


def _compose_names(build_dir):
    r = subprocess.run(["docker", "compose", "-f", os.path.join(build_dir, "docker-compose.yml"), "ps", "--format",
                        "{{.Name}}"], capture_output=True, text=True)
    return [x.strip() for x in r.stdout.splitlines() if x.strip()]


def measured_lab(build_holder):
    """Lab co lay mau docker stats (32e): bat dau sau khi attacker/sniffer len, dung o after()."""
    class MLab(RN.Lab):
        def __enter__(self):
            r = super().__enter__()
            names = sorted(set(_compose_names(self.build)) | {RN.ATTACKER})
            build_holder["sampler"] = StatsSampler(names).start()
            build_holder["names"] = names
            return r

        def __exit__(self, *exc):
            smp = build_holder.get("sampler")
            if smp is not None and not smp._stop.is_set():
                smp.stop()
            return super().__exit__(*exc)
    return MLab


def _waf_containers(m):
    return [sc["container"] for sc in m.get("sidecars", []) if sc.get("kind") == "waf"]


def measure_after(holder):
    """after(): lab con song -> audit log ModSecurity/CRS trong cua so tan cong + dung lay mau docker stats."""
    def after(lab, m, edir, res):
        rows = holder["sampler"].stop() if holder.get("sampler") else []
        with open(os.path.join(edir, "docker_stats.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        res["docker_stats"] = {"samples": len(rows), "containers": holder.get("names", []), "period_s": 5.0}
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(res["attack_start_wall"] - 1))
        until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(res["attack_end_wall"] + 2))
        waf = {}
        for c in _waf_containers(m):
            r = subprocess.run(["docker", "logs", "--since", since, "--until", until, c], capture_output=True,
                               text=True, encoding="utf-8", errors="replace")
            path = os.path.join(edir, f"waf_audit_{c}.log")
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(r.stdout + r.stderr)
            waf[c] = {"file": os.path.basename(path), "lines": (r.stdout + r.stderr).count("\n"),
                      "sha256": hashlib.sha256((r.stdout + r.stderr).encode()).hexdigest()}
        res["waf_audit"] = waf
    return after


def run_spec(lab, st, m, b, spec, logp, audit, rate=None):
    """rate: toc do chinh sach (don vi/giay), None = tran ROE (EV6 chay them 5 req/s)."""
    if spec["kind"] == "fixed":
        return RN.run_policy(lab, st, m, b, spec["policy"], log_path=logp, order=spec["order"], guard=P4.disk_guard,
                             audit=audit, rate=rate)
    return RN.run_chooser(lab, st, m, b, spec["chooser"], log_path=logp, guard=P4.disk_guard, audit=audit, rate=rate)


def policy_work(name, variant, b, tables, lab_cls=None, rate=None, after=None, k=0):
    """work(out, m, edir) cho p4_run.one: chay chinh sach tren lab, tom tat + cham (+ cat tien to).
    after(lab, m, edir, res): goi khi lab CON song (vd. lay log WAF truoc khi ha lab - EV6)."""
    lab_cls = lab_cls or RN.Lab

    def work(out, m, edir):
        res = {"policy": name, "B": b, "behavior": P.ALL_REGISTRY[name][1], "B_grid": list(B_GRID), "rate": rate,
               "seed_k": k}
        spec = make_policy(name, variant, b, tables, k)
        res["policy_describe"] = spec["describe"]
        res["tables_sha256"] = tables.get("_sha256")
        with lab_cls(ROOT, out, m, os.path.join(out, "attack")) as lab:
            if hasattr(lab, "routes"):
                res["attacker_routes"] = lab.routes().strip().splitlines()
                res["attacker_no_default_route"] = "default" not in "\n".join(res["attacker_routes"])
            st = L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"], L.deny_ips_of(m))
            logp = os.path.join(edir, "policy_log.jsonl")
            ap = os.path.join(edir, "policy_audit.jsonl")
            for f in (logp, ap):
                if os.path.exists(f):
                    os.remove(f)
            audit = AuditLog(ap, anchor_path=P4.ANCHORS, read_anchor_paths=HE.anchor_read_paths())
            t0 = time.monotonic()
            res["attack_start_wall"] = time.time()
            log, spent, stop = run_spec(lab, st, m, b, spec, logp, audit, rate=rate)
            res["attack_end_wall"] = time.time()
            res["audit_anchor"] = audit.anchor(f"p7:{variant}:{os.path.basename(edir)}")
            res["audit_anchor"]["path"] = relpath(ap)
            if stop and stop.startswith("DUNG"):
                raise RuntimeError(stop)
            res["wall_s"] = round(time.monotonic() - t0, 1)
            res["timing"] = RN.timing_summary(log, res["wall_s"])
            res["spent"] = spent
            res["budget_ok"] = spent <= b and all(e["spent_after"] <= b for e in log if e["decision"] == "ok")
            if not res["budget_ok"]:
                raise RuntimeError(f"DUNG: chi phi {spent} vuot ngan sach {b}")
            res["refusals"] = sum(1 for e in log if e["decision"] != "ok")
            P4.summarize_log(log, res, stop)
            P4.score_state(out, st, edir, res)
            if res["behavior"] == "prefix":
                gt = json.load(open(os.path.join(out, "gt.json"), encoding="utf-8"))
                rel = json.load(open(os.path.join(out, "gt_relaxed.json"), encoding="utf-8"))
                res["cuts"] = cuts(log, st, gt, rel, B_GRID)
            if after is not None:
                after(lab, m, edir, res)
            if hasattr(lab, "routes"):
                res["tool_containers"] = P4.container_states([RN.ATTACKER, RN.HEALTH, RN.SINK, RN.SNIFFER])
        return res
    return work


def load_tables(path):
    raw = open(path, "rb").read()
    t = json.loads(raw)
    t["_sha256"] = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
    return t


def job_dir(variant, name, b, suffix=""):
    return os.path.join(EXP7, variant, (name if is_prefix(name) else f"{name}_B{b}") + suffix)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("policy", choices=sorted(P.ALL_REGISTRY))
    ap.add_argument("variant")                                   # tXX:N
    ap.add_argument("--B", type=int, default=None)
    ap.add_argument("--tables", default=TABLES)
    ap.add_argument("--mode", default="full")
    ap.add_argument("--slot", type=int, default=0)
    # TASK 32 (bo sung sau pilot): --k seed them (32c, random_fill/eps_greedy), --rep lan lap (32d), --measure
    # (32e: audit CRS + docker stats). Thu muc ket qua rieng: <ten>[_B<b>][_k<k>][_r<rep>].
    ap.add_argument("--k", type=int, default=0)
    ap.add_argument("--rep", type=int, default=0)
    ap.add_argument("--measure", action="store_true")
    a = ap.parse_args(argv)
    if a.k and a.policy not in ("random_fill", "eps_greedy"):
        raise SystemExit("--k chi cho random_fill / eps_greedy (chinh sach co seed)")
    tid, seed = a.variant.split(":")[0], int(a.variant.split(":")[1])
    if tid in HELD_OUT:
        raise SystemExit(f"{tid}: held-out, khong chay pilot")
    v = f"{tid}-s{seed}"
    if is_prefix(a.policy):
        if a.B not in (None, B_MAX):
            raise SystemExit(f"{a.policy} la tien to: chay 1 lan o B_MAX={B_MAX} roi cat, khong nhan --B {a.B}")
        b = B_MAX
    else:
        if a.B not in B_GRID:
            raise SystemExit(f"{a.policy} (fill): --B phai thuoc {B_GRID}")
        b = a.B
    tables = load_tables(a.tables)
    P4.configure_slot(a.slot)
    suffix = (f"_k{a.k}" if a.k else "") + (f"_r{a.rep}" if a.rep else "")
    edir = job_dir(v, a.policy, b, suffix)
    os.makedirs(edir, exist_ok=True)
    inv = os.path.join(EXP7, "run_inventory.jsonl")
    rid = INV.new_run_id(f"{v}-{a.policy}-B{b}{suffix}")
    INV.start(inv, rid, f"policy:{a.policy}", tid, v, mode=a.mode, B=b)
    try:
        holder = {}
        kw = dict(lab_cls=measured_lab(holder), after=measure_after(holder)) if a.measure else {}
        r = P4.one(tid, seed, mode=a.mode, export_dir=edir,
                   work=policy_work(a.policy, v, b, tables, rate=P.PROFILE_RATE.get(a.policy), k=a.k, **kw))
    except BaseException as ex:
        INV.end(inv, rid, "error", error=repr(ex)[:300])
        raise
    INV.end(inv, rid, r.get("status"), oom_killed=r.get("oom_killed"), restarts=r.get("restarts"))
    out = {k_: v_ for k_, v_ in r.items() if k_ != "traceback"}
    if a.policy in P.PROFILE_ORDERS or a.k or a.rep or a.measure:
        out["supplement"] = {"label": SUPP_LABEL, "seed_k": a.k, "rep": a.rep, "measure": a.measure}
    ST.write_json_atomic(os.path.join(edir, "run.json"), out)
    lb = r.get("library") or {}
    print(json.dumps({"status": r.get("status"), "policy": a.policy, "variant": v, "B": b, "spent": lb.get("spent"),
                      "macro_main": (lb.get("recall_main") or {}).get("macro"), "cuts": lb.get("cuts"),
                      "error": r.get("error")}, default=str), flush=True)
    if r.get("status") != "ok":
        print(r.get("traceback") or r.get("error") or "", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
