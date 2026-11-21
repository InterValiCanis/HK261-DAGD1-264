import hashlib
import json
import os

from reconf.schema import FactType, make_fact, Observation, CostVector
from reconf.actions._docker import run_tool, bump

DNSX_IMAGE = "projectdiscovery/dnsx@sha256:8fced0bedf3655e06c9f1805f6277d60d4988a4b13209e24b3d7cde7baa656ec"

def _run_dnsx(candidates: list[str], resolver: str, network: str, timeout_s: int) -> tuple[str, int, str]:
    cmd = ["docker", "run", "-i", "--rm", "--network", network, DNSX_IMAGE,
           "-r", resolver, "-a", "-resp", "-json", "-silent", "-duc"]
    return run_tool(cmd, timeout_s, input="\n".join(candidates))

def _parse(stdout: str) -> list[tuple[str, list[str]]]:
    out = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        a = rec.get("a") or []
        host = rec.get("host")
        if host and a:
            out.append((host, a))
    return out

def run_passive_dns(action):
    zone = action.target
    wordlist = action.params["wordlist"]
    resolver = action.params["resolver"]
    network = action.params["network"]
    candidates = [f"{w}.{zone}" for w in wordlist]
    # Sentinel wildcard: ten chac chan khong ton tai; neu no phan giai -> zone co wildcard.
    sentinel = f"wc-{action.id[:12]}.{zone}" if action.params.get("wildcard_filter", True) else None
    queries = candidates + ([sentinel] if sentinel else [])
    stdout, wall_ms, outcome = _run_dnsx(queries, resolver, network, action.timeout_s)

    raw_hash = hashlib.sha256(stdout.encode("utf-8")).hexdigest()
    from datetime import datetime, timezone
    HERE = os.path.dirname(__file__)
    out_dir = os.path.join(HERE, "..", "..", "..", "runs", "passive_dns")
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_ref = os.path.join(out_dir, f"{action.id}_{ts}.jsonl")
    with open(raw_ref, "w", encoding="utf-8") as f:
        f.write(stdout)

    obs = Observation(action_id=action.id, source="dnsx",
                      raw_ref="file://" + raw_ref, raw_hash=raw_hash,
                      status="ok" if outcome == "ok" else "degraded")
    responses = {}
    bump(responses, outcome, outcome != "ok")
    for line in stdout.splitlines():
        try: bump(responses, json.loads(line).get("status_code") or "other")
        except json.JSONDecodeError: pass
    resolved = _parse(stdout)
    wildcard_ips = {ip for host, ips in resolved if host == sentinel for ip in ips}
    facts = []
    for host, ips in resolved:
        if host == sentinel:
            continue
        if wildcard_ips and set(ips) <= wildcard_ips:
            bump(responses, "wildcard_filtered")
            continue
        facts.append(make_fact(FactType.DOMAIN_DNS, host, provenance=[obs.id]))
        for ip in ips:
            facts.append(make_fact(FactType.IP, ip, provenance=[obs.id]))
    cost = CostVector(requests=len(queries), wall_ms=wall_ms, alerts={}, responses=responses)
    return facts, cost, obs

if __name__ == "__main__":
    import sys
    HERE = os.path.dirname(__file__)
    sys.path.insert(0, os.path.join(HERE, "..", ".."))
    from reconf.schema import Action, FactType
    from reconf.schema.evidence import lineage_ratio
    from reconf.gateway.gateway import Gateway
    from reconf.telemetry import collect_ids_alerts
    from reconf.wet_slice import load_wordlist

    eve = os.path.join(HERE, "..", "..", "..", "range", "gen", "build",
                       "suricata", "logs", "eve.json")
    def ids_total():
        if not os.path.exists(eve):
            return 0
        with open(eve, encoding="utf-8") as f:
            return sum(collect_ids_alerts(f).values())

    before = ids_total()

    action = Action(name="passive_dns", adapter="dnsx", target="example.lab",
                    params={"wordlist": load_wordlist("dns.txt"),
                            "resolver": "10.10.0.53", "network": "range_net"},
                    expected_evidence=[FactType.DOMAIN_DNS, FactType.IP],
                    side_effects="none", tool_digest=DNSX_IMAGE, timeout_s=30)

    gw = Gateway(allow_domains=["example.lab"], allow_cidrs=["10.10.0.0/24"],
                 budget={"requests": 100}, killfile="KILL")
    decision, result = gw.execute(action, run_passive_dns)
    print("decision   :", decision.allow, decision.reason)
    facts, cost, obs = result
    print("obs id/hash:", obs.id, obs.raw_hash[:16])
    print("obs raw_ref:", obs.raw_ref)
    print("cost       : requests=%d wall_ms=%d alerts=%s" % (cost.requests, cost.wall_ms, cost.alerts))
    print("lineage    :", lineage_ratio(facts))
    for f in facts:
        print("  fact:", f.type.value, f.value, "prov=", f.provenance)

    after = ids_total()
    print("IDS alerts before/after:", before, after, "=> delta", after - before)
