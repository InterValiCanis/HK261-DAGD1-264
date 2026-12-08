import json, os, subprocess, sys, threading, time
from collections import Counter
from dataclasses import dataclass, asdict
from urllib.parse import urlsplit
from datetime import datetime, timezone

from reconf.schema import CostVector, upsert
from reconf.gateway.gateway import Gateway, cost_bound
from reconf.gateway.audit import AuditLog
from reconf.eval.metrics import prf1_by_type
from reconf.telemetry import collect_ids_alerts, collect_waf_alerts, collect_zeek_events
from reconf.wet_slice import infer_exposures, _read_lines
from reconf.actions.passive_dns import run_passive_dns
from reconf.actions.http_probe import run_http_probe, run_content_discovery, HTTPX_IMAGE
from reconf.actions.naabu import run_naabu, parse_naabu_ports
from reconf.actions.nuclei import run_nuclei
from baselines.policy import POLICIES, PROFILES, freeze

RUNNERS = {"passive_dns": run_passive_dns, "http_probe": run_http_probe, "naabu": run_naabu,
           "content_discovery": run_content_discovery, "nuclei": run_nuclei}
VIEWS = ("waf", "ids", "zeek", "waf_pl2", "ids_et")
_CRS_PL_MAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "range", "rules", "crs", "crs-4.30.0-paranoia.json")
with open(_CRS_PL_MAP, encoding="utf-8") as _fh:
    CRS_PL = json.load(_fh)["rule_pl"]

# ids = luat tu viet (sid 1xxxxxx), ids_et = ET Open; waf = rule CRS <= PL1 (= view cu), waf_pl2 = <= PL2.
def views_of(key):
    src, rest = key.split(":", 1)
    rid = rest.split("|")[0]
    if src == "ids":
        return ("ids",) if rid.isdigit() and 1000000 <= int(rid) < 2000000 else ("ids_et",)
    if src == "waf":
        pl = CRS_PL.get(rid) or 1
        return ("waf", "waf_pl2") if pl <= 1 else (("waf_pl2",) if pl == 2 else ())
    return (src,)
FAILURES = ("timeout", "error")

@dataclass(frozen=True)
class Budget:
    max_requests: int
    max_wall_ms: int

    def as_gateway(self):
        return {"requests": self.max_requests, "wall_ms": self.max_wall_ms}

# Do CPU/RAM cua container cong cu reconf-* qua cgroup v2 (chinh xac hon tich phan `docker stats`):
# helper khong mang, mount /sys/fs/cgroup chi-doc, in usage_usec (CPU tich luy) + memory.peak moi ~0.1 s;
# `docker events` cho id->ten. cpu_ms = usage cuoi cung truoc khi container thoat (thieu toi da ~0.1 s cuoi);
# mem_mb = memory.peak. Container song < 0.1 s co the khong co mau -> dem vao "unmetered".
METER_NAME = "meter-reconf"
_METER_SH = ('while :; do for d in /cg/docker/*/; do i=${d%/}; i=${i##*/}; '
             'u=$(grep usage_usec "$d/cpu.stat" 2>/dev/null); p=$(cat "$d/memory.peak" 2>/dev/null); '
             'echo "$i ${u#usage_usec } $p"; done; sleep 0.1; done')

class CgroupMeter:
    def __init__(self, image, prefix="reconf-"):
        self.image, self.prefix, self.lock = image, prefix, threading.Lock()
        self.starts, self.last = [], {}   # starts: [(id, name)]; last: id -> (usage_usec, peak_bytes, n)
        self.procs = []
        self._start()

    def _start(self):
        subprocess.run(["docker", "rm", "-f", METER_NAME], capture_output=True, timeout=30)
        ev = subprocess.Popen(["docker", "events", "--filter", "type=container", "--filter", "event=start",
                               "--format", "{{.ID}} {{.Actor.Attributes.name}}"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        me = subprocess.Popen(["docker", "run", "--rm", "--name", METER_NAME, "--network", "none",
                               "-v", "/sys/fs/cgroup:/cg:ro", "--entrypoint", "sh", self.image, "-c", _METER_SH],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
                              env={**os.environ, "MSYS_NO_PATHCONV": "1"})
        self.procs = [ev, me]
        threading.Thread(target=self._events, args=(ev,), daemon=True).start()
        threading.Thread(target=self._meter, args=(me,), daemon=True).start()
        time.sleep(2)

    def _events(self, proc):
        for line in proc.stdout:
            parts = line.split()
            if len(parts) == 2 and parts[1].startswith(self.prefix):
                with self.lock: self.starts.append((parts[0], parts[1]))

    def _meter(self, proc):
        for line in proc.stdout:
            parts = line.split()
            if len(parts) < 2 or not parts[1].isdigit():
                continue
            peak = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
            with self.lock:
                u0, p0, n = self.last.get(parts[0], (0, 0, 0))
                self.last[parts[0]] = (max(u0, int(parts[1])), max(p0, peak), n + 1)

    def mark(self):
        if any(p.poll() is not None for p in self.procs):
            self.close(); self._start()
        with self.lock:
            return len(self.starts)

    def measure(self, i0):
        with self.lock:
            started = self.starts[i0:]
            got = [self.last.get(cid) for cid, _ in started]
        cpu_us = sum(g[0] for g in got if g)
        peak = max((g[1] for g in got if g), default=0)
        return (int(cpu_us / 1000), round(peak / 2**20, 2),
                {"n_containers": len(started), "unmetered": sum(1 for g in got if not g),
                 "n_readings": sum(g[2] for g in got if g)})

    def close(self):
        for p in self.procs:
            if p.poll() is None: p.terminate()
        subprocess.run(["docker", "rm", "-f", METER_NAME], capture_output=True, timeout=30)

# Quyen oracle cua phong lab: doc log defender quanh moi action. Policy/adapter khong thay.
class Oracle:
    def __init__(self, build_dir, waf_containers, settle_s=3, sampler=None):
        self.eve = os.path.join(build_dir, "suricata", "logs", "eve.json")
        self.zh = os.path.join(build_dir, "zeek", "logs", "http.log")
        self.zd = os.path.join(build_dir, "zeek", "logs", "dns.log")
        self.waf, self.settle_s, self.sampler = list(waf_containers), settle_s, sampler

    def _zeek(self):
        return collect_zeek_events(_read_lines(self.zh), _read_lines(self.zd))

    def mark(self):
        t0 = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        return len(_read_lines(self.eve)), self._zeek(), t0, (self.sampler.mark() if self.sampler else 0)

    def resources(self, mark):
        return self.sampler.measure(mark[3]) if self.sampler else (0, 0.0, {})

    def measure(self, mark):
        n0, z0, t0 = mark[:3]
        time.sleep(self.settle_s)
        alerts = collect_ids_alerts(_read_lines(self.eve)[n0:])
        for c in self.waf:
            p = subprocess.run(["docker", "logs", "--since", t0, c], capture_output=True, text=True, timeout=20)
            for k, v in collect_waf_alerts((p.stdout + p.stderr).splitlines()).items():
                alerts[k] = alerts.get(k, 0) + v
        z1 = self._zeek()
        alerts.update({k: z1[k] - z0.get(k, 0) for k in z1 if z1[k] - z0.get(k, 0) > 0})
        return alerts

# Readiness: gui probe warm-up (ngoai so do) toi khi IDS + Zeek(http, dns) deu thuc su ghi nhan.
def warm_up(oracle, env, host, timeout_s=300):
    t0, tries = time.monotonic(), 0
    while time.monotonic() - t0 < timeout_s:
        tries += 1
        mark = oracle.mark()
        subprocess.run(["docker", "run", "--rm", "--dns", env["resolver"], "--network", env["network"],
                        HTTPX_IMAGE, "-u", f"http://{host}", "-silent", "-duc"],
                       capture_output=True, text=True, timeout=60)
        got = oracle.measure(mark)
        if (any(k.startswith("ids:") for k in got) and any(k.startswith("zeek:http") for k in got)
                and any(k.startswith("zeek:dns") for k in got)):
            return {"ready": True, "tries": tries, "elapsed_s": round(time.monotonic() - t0, 1), "probe": by_view(got)}
    raise RuntimeError(f"range chua san sang sau {timeout_s}s ({tries} lan warm-up)")

def by_view(alerts):
    out = dict.fromkeys(VIEWS, 0)
    for k, v in alerts.items():
        for vw in views_of(k):
            out[vw] += v
    return out

def _cost(c):
    return {"requests": c.requests, "bytes": c.bytes_, "wall_ms": c.wall_ms, "cpu_ms": c.cpu_ms, "mem_mb": c.mem_mb,
            "alerts": dict(c.alerts), "responses": dict(c.responses)}

def _template_paths(templates_dir):
    import glob, yaml
    out = []
    for p in sorted(glob.glob(os.path.join(templates_dir, "*.yaml"))):
        with open(p, encoding="utf-8") as fh:
            for blk in yaml.safe_load(fh).get("http", []):
                out += [x.replace("{{BaseURL}}", "") or "/" for x in blk.get("path", [])]
    return out

# Khoa (lop:dich:duong dan) cua tung request ma action gui, dung de do request lap. Phan giai DNS noi bo
# cua httpx/nuclei khong tinh (adapter khong dem no la request). Request retry 429 dem rieng (= lap).
def request_keys(a, cost):
    p, t = a.params, a.target
    if a.name == "passive_dns":
        names = [f"{w}.{t}" for w in p["wordlist"]]
        if p.get("wildcard_filter", True): names.append(f"wc-{a.id[:12]}.{t}")
        keys = ["dns:" + n for n in names]
    elif a.name == "http_probe":
        keys = [f"http:{t}:{p.get('port', 80)}/"]
    elif a.name == "naabu":
        keys = [f"tcp:{t}:{x}" for x in p["ports"].split(",") if x]
    elif a.name == "content_discovery":
        keys = [f"http:{t}:80/" + w.lstrip("/") for w in ["_recon_404_probe_zzq"] + list(p["wordlist"])]
    elif a.name == "nuclei":
        keys = [f"http:{t}:80/" + x.lstrip("/") for x in _template_paths(p["templates_dir"])]
    else:
        keys = []
    return keys, max(cost.requests - len(keys), 0), cost.requests - len(keys) < 0

def _params(a):
    return {k: (len(v) if k == "wordlist" else v) for k, v in a.params.items()
            if k not in ("resolver", "network", "templates_dir")}

ANCHORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "anchors", "audit_anchors.jsonl")

# Ngan sach CUNG (Gateway.within_budget theo c_max): action khong vua phan con lai bi tu choi va BO QUA,
# policy di tiep toi action khac; chi kill switch moi dung run. Location 3xx chi ghi thanh ung vien.
def run_policy(policy, budget, truth, oracle, scope, audit_path):
    gw = Gateway(scope["domains"], scope["cidrs"], budget=budget.as_gateway(), killfile=scope["killfile"])
    if os.path.exists(audit_path): os.remove(audit_path)
    audit = AuditLog(audit_path, anchor_path=ANCHORS)
    found, open_ports, total, trace, stop = {}, {}, CostVector(), [], None
    while stop is None:
        view = freeze(found, open_ports, {k: gw.budget[k] - gw.spent[k] for k in gw.budget})
        nxt = policy.next(view)
        if nxt is None:
            break
        kind, action = nxt
        if action.name not in policy.allowed:
            raise PermissionError(f"{policy.name} sinh action ngoai tap cho phep: {action.name}")
        mark = oracle.mark()
        decision, result = gw.execute(action, RUNNERS[action.name])
        entry = {"action_id": action.id, "name": action.name, "target": action.target,
                 "allow": decision.allow, "reason": decision.reason}
        if not decision.allow:
            audit.append(entry)
            if decision.reason == "kill_switch":
                stop = decision.reason
            continue
        facts, cost, obs = result
        cmax = cost_bound(action)
        cands = [{**c, "in_scope": gw.in_scope(urlsplit(c["location"]).hostname or "")}
                 for c in getattr(obs, "candidates", [])]
        cost.alerts = oracle.measure(mark)
        cost.cpu_ms, cost.mem_mb, res = oracle.resources(mark)
        keys, retries, key_mismatch = request_keys(action, cost)
        if action.name == "naabu":
            with open(obs.raw_ref[len("file://"):], encoding="utf-8") as fh:
                open_ports[action.target] = parse_naabu_ports(fh.read())
        for f in facts: upsert(found, f)
        for ef in infer_exposures(found): upsert(found, ef)
        gw.charge({"requests": cost.requests, "wall_ms": cost.wall_ms})
        peak = max(total.mem_mb if trace else 0.0, cost.mem_mb)
        total = total.merge(cost)
        total.mem_mb = peak   # merge cong don mem_mb; voi RAM chi dinh moi co nghia
        m = prf1_by_type(found, truth)
        audit.append({**entry, "n_facts": len(facts), "footprint": cost.alerts, "redirect_candidates": cands})
        trace.append({"i": len(trace), "step": kind, "obs_status": obs.status,
                      "action": {"name": action.name, "target": action.target, "params": _params(action)},
                      "cost": _cost(cost), "cum_cost": _cost(total), "resource_sampling": res,
                      "req_keys": keys, "req_retries": retries, "req_key_mismatch": key_mismatch,
                      "c_max": cmax, "c_max_violation": cost.requests > cmax["requests"],
                      "redirect_candidates": cands,
                      "footprint_by_view": by_view(cost.alerts), "cum_footprint_by_view": by_view(total.alerts),
                      "n_found": len(found), "n_verified": m["overall"]["tp"], "prf1": m})
    degraded = [{"i": s["i"], "name": s["action"]["name"], "target": s["action"]["target"],
                 "responses": {k: v for k, v in s["cost"]["responses"].items() if k in FAILURES}}
                for s in trace if s["obs_status"] == "degraded"]
    return {"policy": policy.name, "budget": asdict(budget), "config": policy.describe(),
            "stop_reason": stop or "plan_exhausted", "audit_anchor": audit.anchor(os.path.basename(audit_path)),
            "audit_ok": audit.verify_with_anchor(),
            "n_rejected": {r: n for r, n in Counter(e["reason"] for e in audit._records() if not e["allow"]).items()},
            "degraded": bool(degraded), "degraded_actions": degraded, "trace": trace,
            "final": trace[-1]["prf1"] if trace else prf1_by_type({}, truth),
            "facts": [{"type": k[0], "value": k[1], "state": f.state.value, "n_prov": len(f.provenance)}
                      for k, f in sorted(found.items())]}

# Run DEGRADED (co action timeout/error) -> chay lai toan bo run, toi da k lan. Adapter KHONG tu retry,
# nen cost moi run van trung thuc; cac lan degraded duoc giu lai lam bang chung.
def run_clean(make_policy, budget, truth, oracle, scope, stem, out_dir, k=2, log=print):
    attempts = []
    for j in range(k + 1):
        run = run_policy(make_policy(), budget, truth, oracle, scope,
                         os.path.join(out_dir, f"{stem}_a{j}_audit.jsonl"))
        attempts.append({"attempt": j, "degraded": run["degraded"], "degraded_actions": run["degraded_actions"]})
        if not run["degraded"]:
            break
        with open(os.path.join(out_dir, f"{stem}_a{j}_DEGRADED.json"), "w", encoding="utf-8") as fh:
            json.dump(run, fh, indent=1, ensure_ascii=False)
        log(f"  [DEGRADED] {stem} attempt {j}: {run['degraded_actions']}"
            + (" -> chay lai" if j < k else " -> het luot, giu run degraded"))
    run["attempts"], run["reruns"] = attempts, len(attempts) - 1
    return run

def summarize(run, checkpoints):
    t = run["trace"]
    last = t[-1] if t else None
    first = next((s for s in t if s["n_verified"] > 0), None)
    cov = {}
    for b in checkpoints:
        within = [s for s in t if s["cum_cost"]["requests"] <= b]
        cov[b] = within[-1]["prf1"]["overall"]["recall"] if within else 0.0
    req = last["cum_cost"]["requests"] if last else 0
    ver = last["n_verified"] if last else 0
    return {"requests": req, "wall_ms": last["cum_cost"]["wall_ms"] if last else 0,
            "alerts": last["cum_footprint_by_view"] if last else dict.fromkeys(VIEWS, 0),
            "coverage_at": cov, "req_per_verified": (req / ver) if ver else None,
            "ttfv_requests": first["cum_cost"]["requests"] if first else None,
            "ttfv_wall_ms": first["cum_cost"]["wall_ms"] if first else None,
            "n_actions": len(t), "stop_reason": run["stop_reason"], "audit_ok": run["audit_ok"]}

if __name__ == "__main__":
    import argparse, dataclasses, statistics as st
    HERE = os.path.dirname(os.path.abspath(__file__))
    ROOT = os.path.join(HERE, "..")
    sys.path.insert(0, os.path.join(ROOT, "range", "gen"))
    from groundtruth import generate_facts
    from loader import load_spec

    ap = argparse.ArgumentParser()
    ap.add_argument("topo", nargs="?", default="t01")
    ap.add_argument("--policies", default="passive_only,fixed_low,fixed_default,fixed_aggressive,random,greedy_static_yield,auto_recon_historical")
    ap.add_argument("--seeds", default="1,2,3,4,5")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--max-requests", type=int, default=200)
    ap.add_argument("--max-wall-ms", type=int, default=600000)
    ap.add_argument("--checkpoints", default="10,25,50")
    ap.add_argument("--tag", default="")
    ap.add_argument("--max-reruns", type=int, default=2)
    ap.add_argument("--skip-existing", action="store_true")
    ap.add_argument("--allow-heldout", action="store_true")
    ap.add_argument("--no-wildcard-filter", action="store_true")
    ap.add_argument("--variant", default="", help="nhan run phu (vd unbounded); can --tag, khong vao dataset chinh")
    ap.add_argument("--no-resources", action="store_true")
    ap.add_argument("--out-dir", default="")
    a = ap.parse_args()
    if (a.no_wildcard_filter or a.variant) and not a.tag:
        sys.exit("--no-wildcard-filter/--variant can --tag rieng de khong lan vao dataset chinh")
    variant = "naive_nowildcard" if a.no_wildcard_filter else (a.variant or None)

    import yaml
    with open(os.path.join(ROOT, "range", "spec", "manifest.yaml"), encoding="utf-8") as fh:
        split = {t["id"]: t["split"] for t in yaml.safe_load(fh)["topologies"]}
    if split.get(a.topo) != "dev" and not a.allow_heldout:
        sys.exit(f"{a.topo}: split={split.get(a.topo)} -> tu choi chay (held-out de danh GD2)")

    spec = load_spec(os.path.join(ROOT, "range", "spec", f"{a.topo}.yaml"))
    truth = generate_facts(spec)
    sds = [sd for d in spec["domains"] for sd in d["subdomains"]]
    waf = [sd["name"] for sd in sds if any(s.get("waf") for s in sd["services"])]
    sampler = None if a.no_resources else CgroupMeter(HTTPX_IMAGE)
    oracle = Oracle(os.path.join(ROOT, "range", "gen", "build", a.topo), waf, sampler=sampler)
    scope = {"domains": [d["name"] for d in spec["domains"]], "cidrs": [spec["network"]], "killfile": "KILL"}
    env = {"resolver": "10.10.0.53", "network": "range_net",
           "templates_dir": os.path.abspath(os.path.join(ROOT, "range", "nuclei", "templates"))}
    budget = Budget(a.max_requests, a.max_wall_ms)
    cps = [int(x) for x in a.checkpoints.split(",")]
    out_dir = a.out_dir or os.path.join(HERE, "out"); os.makedirs(out_dir, exist_ok=True)
    warm_host = f"{sds[0]['name']}.{spec['domains'][0]['name']}"
    print("warm-up:", warm_up(oracle, env, warm_host))

    for pname in a.policies.split(","):
        sums = []
        reps = ([("s", int(x)) for x in a.seeds.split(",")] if POLICIES[pname].seeded
                else [("run", i + 1) for i in range(a.runs)])
        for i, (lbl, val) in enumerate(reps):
            stem = f"{a.topo}_{pname}{a.tag}_{lbl}{val}"
            path = os.path.join(out_dir, stem + ".json")
            if a.skip_existing and os.path.exists(path):
                with open(path, encoding="utf-8") as fh: run = json.load(fh)
                s = summarize(run, cps); sums.append((run, s))
                print(f"[{pname} {lbl}{val}] (da co, bo qua)")
                continue
            cls = POLICIES[pname]
            kw = {"intensity": dataclasses.replace(PROFILES[cls.profile], wildcard_filter=False)} if a.no_wildcard_filter else {}
            make = ((lambda v=val: cls(scope["domains"], env, seed=v, **kw)) if cls.seeded
                    else (lambda: cls(scope["domains"], env, **kw)))
            run = run_clean(make, budget, truth, oracle, scope, stem, out_dir, k=a.max_reruns)
            run.update({"topology": a.topo, "rep": f"{lbl}{val}", "variant": variant})
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(run, fh, indent=1, ensure_ascii=False)
            s = summarize(run, cps); sums.append((run, s))
            print(f"[{pname} {lbl}{val}] actions={s['n_actions']} req={s['requests']} alerts={s['alerts']} "
                  f"recall={run['final']['overall']['recall']:.3f} stop={s['stop_reason']} audit_ok={s['audit_ok']} "
                  f"reruns={run['reruns']} degraded={run['degraded']}")
        print(f"\n===== {pname} @ budget(req={budget.max_requests}, wall_ms={budget.max_wall_ms}) x{len(reps)} =====")
        print(f"  config          : {json.dumps(sums[0][0]['config'], ensure_ascii=False)}")
        for t, v in sums[0][0]["final"].items():
            f1s = [r["final"][t]["f1"] if t in r["final"] else 0.0 for r, _ in sums]
            print(f"  {t:12s} P={v['precision']:.2f} R={v['recall']:.2f} F1={v['f1']:.2f} (tp={v['tp']} fp={v['fp']} fn={v['fn']})  F1/run={f1s}")
        col = lambda k: [s[k] for _, s in sums]
        print(f"  requests        : {col('requests')}")
        print(f"  wall_ms(adapter): {col('wall_ms')}")
        for vw in VIEWS:
            print(f"  alerts {vw:5s}    : {[s['alerts'][vw] for _, s in sums]}")
        for b in cps:
            print(f"  coverage@{b:<4d}   : {[round(s['coverage_at'][b], 3) for _, s in sums]}")
        print(f"  req/verified    : {[round(x, 2) if x else None for x in col('req_per_verified')]}")
        print(f"  TTFV (req, ms)  : {list(zip(col('ttfv_requests'), col('ttfv_wall_ms')))}")
        print(f"  reruns          : {[r['reruns'] for r, _ in sums]}")
        print(f"  responses/run   : {[r['trace'][-1]['cum_cost']['responses'] if r['trace'] else {} for r, _ in sums]}")
        print(f"  order run1      : {[t['step'][:5] + '@' + t['action']['target'].split('.')[0] for t in sums[0][0]['trace']]}")
        print(f"  stop / audit_ok : {col('stop_reason')} / {col('audit_ok')}\n")
    if sampler: sampler.close()
