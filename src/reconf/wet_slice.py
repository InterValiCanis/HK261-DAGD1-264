import os, time, subprocess
from datetime import datetime, timezone
from urllib.parse import urlsplit

from reconf.schema import FactType, EvidenceState, CostVector, Action, make_fact, upsert, lineage_ratio
from reconf.gateway.gateway import Gateway
from reconf.gateway.audit import AuditLog
from reconf.eval.metrics import prf1_by_type
from reconf.telemetry import collect_ids_alerts, collect_waf_alerts, collect_zeek_events
from reconf.actions.passive_dns import run_passive_dns, DNSX_IMAGE
from reconf.actions.http_probe import run_http_probe, run_content_discovery, HTTPX_IMAGE

RUNNERS = {
    "passive_dns": run_passive_dns,
    "http_probe": run_http_probe,
    "content_discovery": run_content_discovery,
}

_ADMIN_EXPOSURE = {"/admin": "exposed_admin_panel"}

_WORDLISTS = os.path.join(os.path.dirname(__file__), "..", "..", "range", "wordlists")

def load_wordlist(name):
    with open(os.path.join(_WORDLISTS, name), encoding="utf-8") as f:
        words = f.read().split("\n")
    if words and words[-1] == "": words.pop()
    return words

def _read_lines(path):
    if not os.path.exists(path): return []
    with open(path, encoding="utf-8") as f: return f.readlines()

def _waf_since(container, since_iso):
    try:
        p = subprocess.run(["docker","logs","--since",since_iso,container],
                           capture_output=True, text=True, timeout=20)
        return collect_waf_alerts((p.stdout + p.stderr).splitlines())
    except Exception:
        return {}

def infer_exposures(found: dict) -> list:
    out = []
    for key, f in found.items():
        if key[0] != "endpoint": continue
        path = urlsplit(f.value).path
        if path in _ADMIN_EXPOSURE:
            out.append(make_fact(FactType.EXPOSURE, _ADMIN_EXPOSURE[path],
                                 attributes={"path": path},
                                 state=EvidenceState.INFERRED,
                                 provenance=list(f.provenance)))
    return out

def build_plan():
    resolver, network = "10.10.0.53", "range_net"
    wl_dns = load_wordlist("dns.txt")
    wl_cd = load_wordlist("content_discovery.txt")
    base = {"resolver": resolver, "network": network}
    return [
        Action(name="passive_dns", adapter="dnsx", target="example.lab",
               params={**base, "wordlist": wl_dns},
               side_effects="none", tool_digest=DNSX_IMAGE, timeout_s=30),
        Action(name="http_probe", adapter="httpx", target="www.example.lab",
               params=dict(base), side_effects="none", tool_digest=HTTPX_IMAGE, timeout_s=30),
        Action(name="http_probe", adapter="httpx", target="admin.example.lab",
               params=dict(base), side_effects="none", tool_digest=HTTPX_IMAGE, timeout_s=30),
        Action(name="content_discovery", adapter="httpx", target="www.example.lab",
               params={**base, "wordlist": wl_cd, "rate_per_min": 60},
               side_effects="none", tool_digest=HTTPX_IMAGE, timeout_s=120),
        Action(name="content_discovery", adapter="httpx", target="admin.example.lab",
               params={**base, "wordlist": wl_cd, "rate_per_min": 60},
               side_effects="none", tool_digest=HTTPX_IMAGE, timeout_s=120),
    ]

def run_wet_slice(truth, plan, gw, audit, eve, zeek_http, zeek_dns, verbose=False):
    found = {}
    total = CostVector()
    for action in plan:
        runner = RUNNERS[action.name]
        n0_ids = len(_read_lines(eve))
        z0 = collect_zeek_events(_read_lines(zeek_http), _read_lines(zeek_dns))
        t0 = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        decision, result = gw.execute(action, runner)
        if not decision.allow:
            audit.append({"action_id": action.id, "name": action.name,
                          "target": action.target, "allow": False, "reason": decision.reason})
            continue
        facts, cost, obs = result
        time.sleep(3)
        ids_fp = collect_ids_alerts(_read_lines(eve)[n0_ids:])
        waf_fp = _waf_since("www", t0) if action.target.startswith("www") else {}
        z1 = collect_zeek_events(_read_lines(zeek_http), _read_lines(zeek_dns))
        zeek_fp = {k: z1[k] - z0.get(k, 0) for k in z1 if z1[k] - z0.get(k, 0) > 0}
        cost.alerts = {**ids_fp, **waf_fp, **zeek_fp}
        for f in facts: upsert(found, f)
        gw.charge({"requests": cost.requests})
        total = total.merge(cost)
        audit.append({"action_id": action.id, "name": action.name, "target": action.target,
                      "allow": True, "reason": decision.reason,
                      "n_facts": len(facts), "footprint": cost.alerts})
        if verbose:
            print(f"  [{action.name:16s} {action.target:18s}] facts={len(facts)} req={cost.requests} ids={ids_fp} waf={waf_fp} zeek={zeek_fp}")
    for ef in infer_exposures(found):
        upsert(found, ef)
    return {"metrics": prf1_by_type(found, truth),
            "lineage": lineage_ratio(list(found.values())),
            "footprint": total.alerts, "total_requests": total.requests,
            "audit_ok": audit.verify(), "n_facts": len(found)}

if __name__ == "__main__":
    import sys, statistics as st
    HERE = os.path.dirname(__file__)
    sys.path.insert(0, os.path.join(HERE, ".."))
    sys.path.insert(0, os.path.join(HERE, "..", "..", "range", "gen"))
    from groundtruth import generate_facts
    from loader import load_spec

    spec = load_spec(os.path.join(HERE, "..", "..", "range", "spec", "t01.yaml"))
    truth = generate_facts(spec)
    base = os.path.join(HERE, "..", "..", "range", "gen", "build", "t01")
    eve        = os.path.join(base, "suricata", "logs", "eve.json")
    zeek_http  = os.path.join(base, "zeek", "logs", "http.log")
    zeek_dns   = os.path.join(base, "zeek", "logs", "dns.log")
    plan = build_plan()
    audit_path = os.path.join(HERE, "wet_audit.jsonl")

    runs = []
    for i in range(3):
        if os.path.exists(audit_path): os.remove(audit_path)
        gw = Gateway(allow_domains=["example.lab"], allow_cidrs=["10.10.0.0/24"],
                     budget={"requests": 1000}, killfile="KILL")
        audit = AuditLog(audit_path)
        print(f"########## RUN {i+1} ##########")
        out = run_wet_slice(truth, plan, gw, audit, eve, zeek_http, zeek_dns, verbose=(i == 0))
        runs.append(out)
        print(f"  => F1(overall)={out['metrics']['overall']['f1']:.3f} lineage={out['lineage']:.3f} audit_ok={out['audit_ok']} n_facts={out['n_facts']}")

    def ids_tot(fp): return sum(v for k, v in fp.items() if k.startswith("ids:"))
    f1s = [r["metrics"]["overall"]["f1"] for r in runs]
    lins = [r["lineage"] for r in runs]
    idss = [ids_tot(r["footprint"]) for r in runs]

    print("\n===== UTILITY (P/R/F1 theo fact-type) — tach khoi footprint =====")
    for t, v in runs[0]["metrics"].items():
        print(f"  {t:12s} P={v['precision']:.2f} R={v['recall']:.2f} F1={v['f1']:.2f}  (tp={v['tp']} fp={v['fp']} fn={v['fn']})")
    print(f"  overall F1 : median={st.median(f1s):.3f} range=({min(f1s):.3f},{max(f1s):.3f})")
    print(f"  lineage    : median={st.median(lins):.3f} range=({min(lins):.3f},{max(lins):.3f})  (yeu cau >=0.95)")
    print(f"  audit_ok   : {[r['audit_ok'] for r in runs]}")

    print("\n===== FOOTPRINT (alerts theo rule|severity) — KHONG gop vao utility =====")
    print(f"  ids tong   : median={st.median(idss)} range=({min(idss)},{max(idss)})  per-run={idss}")
    print(f"  footprint run1: {runs[0]['footprint']}")
