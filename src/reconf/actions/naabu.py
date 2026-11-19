import hashlib, json, os
from datetime import datetime, timezone
from reconf.schema import Observation, CostVector
from reconf.actions._docker import run_tool, bump

NAABU_IMAGE = "projectdiscovery/naabu@sha256:67c120a669954b768354197fc04328e08027898dc821bc8f276b3e26cd21f6aa"

def _run_naabu(target, ports, resolver, network, timeout_s):
    cmd = ["docker","run","--rm","--dns",resolver,"--network",network,NAABU_IMAGE,
           "-host",target,"-p",ports,"-s","c","-r",resolver,"-json","-silent","-duc"]
    return run_tool(cmd, timeout_s)

def parse_naabu_ports(stdout):
    ports = []
    for line in stdout.splitlines():
        line=line.strip()
        if not line: continue
        try: rec=json.loads(line)
        except json.JSONDecodeError: continue
        p = rec.get("port")
        if p and p not in ports: ports.append(p)
    return sorted(ports)

def run_naabu(action):
    target = action.target
    ports = action.params["ports"]
    resolver = action.params["resolver"]; network = action.params["network"]
    stdout, wall_ms, outcome = _run_naabu(target, ports, resolver, network, action.timeout_s)
    raw_hash = hashlib.sha256(stdout.encode("utf-8")).hexdigest()
    HERE = os.path.dirname(__file__)
    out_dir = os.path.join(HERE,"..","..","..","runs","naabu"); os.makedirs(out_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_ref = os.path.join(out_dir, f"{action.id}_{ts}.jsonl")
    with open(raw_ref,"w",encoding="utf-8") as f: f.write(stdout)
    obs = Observation(action_id=action.id, source="naabu",
                      raw_ref="file://"+raw_ref, raw_hash=raw_hash,
                      status="ok" if outcome == "ok" else "degraded")
    n_scanned = len([x for x in ports.replace("-", ",").split(",") if x])
    responses = {}
    if outcome == "ok":
        n_open = len(parse_naabu_ports(stdout))
        bump(responses, "open", n_open); bump(responses, "closed", n_scanned - n_open)
    else:
        bump(responses, outcome)
    cost = CostVector(requests=n_scanned, wall_ms=wall_ms, alerts={}, responses=responses)
    return [], cost, obs
