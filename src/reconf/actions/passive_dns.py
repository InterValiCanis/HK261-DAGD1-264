import hashlib
import json
import os
import subprocess
import time

from reconf.schema import FactType, make_fact, Observation, CostVector

DNSX_IMAGE = "projectdiscovery/dnsx@sha256:8fced0bedf3655e06c9f1805f6277d60d4988a4b13209e24b3d7cde7baa656ec"

def _run_dnsx(candidates: list[str], resolver: str, network: str, timeout_s: int) -> tuple[str, int]:
    cmd = ["docker", "run", "-i", "--rm", "--network", network, DNSX_IMAGE,
           "-r", resolver, "-a", "-resp", "-json", "-silent", "-duc"]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, input="\n".join(candidates), capture_output=True,
                              text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        wall_ms = int((time.perf_counter() - t0) * 1000)
        return "", wall_ms
    wall_ms = int((time.perf_counter() - t0) * 1000)
    if proc.returncode != 0:
        return "", wall_ms
    return proc.stdout, wall_ms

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
    stdout, wall_ms = _run_dnsx(candidates, resolver, network, action.timeout_s)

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
                      raw_ref="file://" + raw_ref, raw_hash=raw_hash)
    facts = []
    for host, ips in _parse(stdout):
        facts.append(make_fact(FactType.DOMAIN_DNS, host, provenance=[obs.id]))
        for ip in ips:
            facts.append(make_fact(FactType.IP, ip, provenance=[obs.id]))
    cost = CostVector(requests=len(candidates), wall_ms=wall_ms, alerts={})
    return facts, cost, obs

if __name__ == "__main__":
    import sys
    HERE = os.path.dirname(__file__)
    sys.path.insert(0, os.path.join(HERE, "..", ".."))
    from reconf.schema import Action, FactType
    from reconf.schema.evidence import lineage_ratio
    from reconf.gateway.gateway import Gateway
    from reconf.telemetry import collect_ids_alerts

    eve = os.path.join(HERE, "..", "..", "..", "range", "gen", "build",
                       "suricata", "logs", "eve.json")
    def ids_total():
        if not os.path.exists(eve):
            return 0
        with open(eve, encoding="utf-8") as f:
            return sum(collect_ids_alerts(f).values())

    before = ids_total()

    action = Action(name="passive_dns", adapter="dnsx", target="example.lab",
                    params={"wordlist": ["www", "admin", "mail", "ftp",
                                         "admin-old", "dev", "staging", "api"],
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
