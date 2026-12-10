import hashlib, json, os
from datetime import datetime, timezone
from reconf.schema import FactType, EvidenceState, make_fact, Observation, CostVector
from reconf.actions._docker import run_tool, bump, assert_no_redirect, RedirectFlagError
from reconf.actions.nuclei_guard import assert_nuclei_safe, verify_templates, load_allowlist

NUCLEI_IMAGE = "projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
ALLOWLIST = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "range", "nuclei", "allowlist.json"))

_TID_TO_EXPOSURE = {"exposed-admin-panel": "exposed_admin_panel"}

def _template_sha256(templates_dir, tid):
    p = os.path.join(templates_dir, f"{tid}.yaml")
    if not os.path.exists(p): return ""
    with open(p, "rb") as f: return hashlib.sha256(f.read()).hexdigest()

def assert_templates_no_redirect(templates_dir):
    """Template nuclei khai redirects/host-redirects: true -> tu choi (-dr da tat, day la chot thu hai)."""
    import glob, yaml
    for p in sorted(glob.glob(os.path.join(templates_dir, "*.yaml"))):
        with open(p, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        for blk in doc.get("http", []) + doc.get("requests", []):
            if blk.get("redirects") or blk.get("host-redirects"):
                raise RedirectFlagError(f"template theo redirect bi cam: {os.path.basename(p)}")

def _run_nuclei(url, templates_dir, resolver, network, timeout_s, allowlist=None):
    allowed, _ = load_allowlist(allowlist or ALLOWLIST)
    verify_templates(templates_dir, allowed)
    assert_templates_no_redirect(templates_dir)
    cmd = ["docker","run","--rm","--dns",resolver,"--network",network,
           "-v", f"{templates_dir}:/templates:ro", NUCLEI_IMAGE,
           "-u", url, "-t", "/templates/", "-dr", "-ni", "-jsonl", "-silent", "-duc"]
    return run_tool(assert_nuclei_safe(assert_no_redirect(cmd)), timeout_s)

def run_nuclei(action):
    target = action.target
    resolver = action.params["resolver"]; network = action.params["network"]
    templates_dir = action.params["templates_dir"]
    url = f"http://{target}"
    stdout, wall_ms, outcome = _run_nuclei(url, templates_dir, resolver, network, action.timeout_s)
    raw_hash = hashlib.sha256(stdout.encode("utf-8")).hexdigest()
    HERE = os.path.dirname(__file__)
    out_dir = os.path.join(HERE,"..","..","..","runs","nuclei"); os.makedirs(out_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_ref = os.path.join(out_dir, f"{action.id}_{ts}.jsonl")
    with open(raw_ref,"w",encoding="utf-8") as f: f.write(stdout)
    obs = Observation(action_id=action.id, source="nuclei",
                      raw_ref="file://"+raw_ref, raw_hash=raw_hash,
                      status="ok" if outcome == "ok" else "degraded")
    facts = []
    for line in stdout.splitlines():
        line=line.strip()
        if not line: continue
        try: rec=json.loads(line)
        except json.JSONDecodeError: continue
        tid = rec.get("template-id") or rec.get("templateID")
        val = _TID_TO_EXPOSURE.get(tid)
        if val:
            facts.append(make_fact(FactType.EXPOSURE, val, attributes={"path":"/admin","via":"nuclei",
                                               "template_sha256": _template_sha256(templates_dir, tid)},
                                   state=EvidenceState.OBSERVED, provenance=[obs.id]))
    responses = {}
    if outcome == "ok": bump(responses, "match" if facts else "nomatch")
    else: bump(responses, outcome)
    cost = CostVector(requests=1, wall_ms=wall_ms, alerts={}, responses=responses)
    return facts, cost, obs
