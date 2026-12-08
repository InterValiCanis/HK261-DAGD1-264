import hashlib, json, os, subprocess, time
from urllib.parse import urljoin
from datetime import datetime, timezone
from reconf.schema import FactType, make_fact, Observation, CostVector
from reconf.schema import canon_service, canon_url
from reconf.actions._docker import run_tool, bump, assert_no_redirect

def _status_class(code):
    if code in (403, 404, 429): return str(code)
    if code and 200 <= code < 300: return "2xx"
    if code and 300 <= code < 400: return "3xx"
    return "other"

HTTPX_IMAGE = "projectdiscovery/httpx@sha256:f8275a7c6aaec187249df9eaf4ad9196f4677adfc6a51a47b4aaa1d4db4f8ffc"

DEFAULT_PORT = {"http": 80, "https": 443}

def target_url(host, scheme="http", port=None, path=""):
    """URL DUNG scheme + cong cua action (bo cong mac dinh cua scheme de gia tri fact on dinh)."""
    scheme = scheme.lower()
    if scheme not in DEFAULT_PORT:
        raise ValueError(f"scheme khong ho tro: {scheme}")
    port = int(port or DEFAULT_PORT[scheme])
    hp = host if port == DEFAULT_PORT[scheme] else f"{host}:{port}"
    return f"{scheme}://{hp}{path}"

# httpx mac dinh: (1) KHONG theo redirect - cam tuong minh bang assert_no_redirect; (2) BO QUA scheme cua input,
# thu HTTPS roi moi HTTP -> co the gui 2 request toi cong khac voi action. -nfs (-no-fallback-scheme) bat httpx
# dung DUNG scheme cua input -> moi URL dung 1 request toi dung scheme/cong. -location chi ghi header Location.
NO_FALLBACK = "-nfs"

def _run_httpx(url, resolver, network, timeout_s):
    cmd = ["docker","run","--rm","--dns",resolver,"--network",network,HTTPX_IMAGE,
           "-u",url,"-json","-td","-location","-silent","-duc",NO_FALLBACK,"-retries","0"]
    return run_tool(assert_no_redirect(cmd), timeout_s)

def redirect_candidates(rec):
    """3xx + Location -> ung vien (URL tuyet doi). KHONG truy cap; chi action moi qua Gateway moi duoc."""
    code, loc = rec.get("status_code"), rec.get("location")
    if not (code and 300 <= code < 400 and loc):
        return []
    src = rec.get("url") or rec.get("input") or ""
    return [{"from": src, "status": code, "location": urljoin(src, loc)}]

def run_http_probe(action):
    target = action.target
    resolver = action.params["resolver"]
    network = action.params["network"]
    scheme = action.params.get("scheme", "http")
    port = action.params.get("port", DEFAULT_PORT.get(scheme, 80))
    url = target_url(target, scheme, port)
    stdout, wall_ms, outcome = _run_httpx(url, resolver, network, action.timeout_s)

    raw_hash = hashlib.sha256(stdout.encode("utf-8")).hexdigest()
    HERE = os.path.dirname(__file__)
    out_dir = os.path.join(HERE,"..","..","..","runs","http_probe")
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_ref = os.path.join(out_dir, f"{action.id}_{ts}.jsonl")
    with open(raw_ref,"w",encoding="utf-8") as f: f.write(stdout)
    obs = Observation(action_id=action.id, source="httpx",
                      raw_ref="file://"+raw_ref, raw_hash=raw_hash,
                      status="ok" if outcome == "ok" else "degraded")
    candidates = []

    facts = []
    nbytes = 0
    responses = {}
    bump(responses, outcome, outcome != "ok")
    for line in stdout.splitlines():
        line = line.strip()
        if not line: continue
        try: rec = json.loads(line)
        except json.JSONDecodeError: continue
        scheme = rec.get("scheme") or scheme
        port = rec.get("port") or port
        a = rec.get("a") or []
        ip = a[0] if a else rec.get("host")
        server = rec.get("webserver") or ""
        nbytes += int(rec.get("content_length") or 0)
        bump(responses, _status_class(rec.get("status_code")))
        candidates += redirect_candidates(rec)
        if server:
            prod = server.split("/")[0].strip().lower()
            facts.append(make_fact(FactType.TECHNOLOGY, prod, attributes={"server": server}, provenance=[obs.id]))
        if ip:
            facts.append(make_fact(FactType.SERVICE, canon_service(ip, int(port), scheme), provenance=[obs.id]))

    if not responses: bump(responses, "no_response")
    obs.candidates = candidates
    cost = CostVector(requests=1, bytes_=nbytes, wall_ms=wall_ms, alerts={}, responses=responses)
    return facts, cost, obs

def _run_httpx_list(urls, resolver, network, timeout_s, rate_per_min, delay_ms=0):
    cmd = ["docker","run","-i","--rm","--dns",resolver,"--network",network,HTTPX_IMAGE,
           "-json","-silent","-hash","sha256","-location","-t","1","-rlm",str(rate_per_min),"-duc",
           NO_FALLBACK,"-retries","0"]
    if delay_ms:
        cmd += ["-delay", f"{delay_ms}ms"]
    return run_tool(assert_no_redirect(cmd), timeout_s, input="\n".join(urls))

def _body_hash(rec):
    h = rec.get("hash") or {}
    return h.get("body_sha256") or rec.get("body_sha256") or ""

def run_content_discovery(action):
    base = action.target
    wordlist = action.params["wordlist"]
    resolver = action.params["resolver"]
    network = action.params["network"]
    rate_per_min = action.params.get("rate_per_min", 60)
    max_rounds = action.params.get("max_rounds", 4)

    scheme = action.params.get("scheme", "http")
    port = action.params.get("port", DEFAULT_PORT.get(scheme, 80))
    sentinel = "_recon_404_probe_zzq"
    all_urls = [target_url(base, scheme, port, "/" + sentinel)] + [target_url(base, scheme, port, "/" + p) for p in wordlist]

    results = {}
    pending = list(all_urls)
    total_requests = 0
    total_wall = 0
    raw_all = []
    delay_ms = 0
    rounds = 0
    responses = {}
    degraded = False
    while pending and rounds < max_rounds:
        stdout, wall, outcome = _run_httpx_list(pending, resolver, network, action.timeout_s, rate_per_min, delay_ms)
        if outcome != "ok":
            bump(responses, outcome); degraded = True
        total_requests += len(pending)
        total_wall += wall
        raw_all.append(stdout)
        seen = set()
        retry = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line: continue
            try: rec = json.loads(line)
            except json.JSONDecodeError: continue
            iu = rec.get("input") or rec.get("url")
            seen.add(iu)
            bump(responses, _status_class(rec.get("status_code")))
            if rec.get("status_code") == 429:
                retry.append(iu)
            else:
                results[iu] = rec
        missing = [u for u in pending if u not in seen]
        if outcome == "ok": bump(responses, "no_response", len(missing))
        pending = retry + missing
        rounds += 1
        delay_ms = 300 if delay_ms == 0 else delay_ms * 2
        if pending:
            time.sleep(1)

    stdout_all = "\n".join(raw_all)
    raw_hash = hashlib.sha256(stdout_all.encode("utf-8")).hexdigest()
    HERE = os.path.dirname(__file__)
    out_dir = os.path.join(HERE,"..","..","..","runs","content_discovery")
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_ref = os.path.join(out_dir, f"{action.id}_{ts}.jsonl")
    with open(raw_ref,"w",encoding="utf-8") as f: f.write(stdout_all)
    obs = Observation(action_id=action.id, source="httpx-cd",
                      raw_ref="file://"+raw_ref, raw_hash=raw_hash,
                      status="degraded" if degraded else "ok")
    obs.candidates = [c for r in results.values() for c in redirect_candidates(r)]

    sentinel_url = all_urls[0]
    soft = results.get(sentinel_url)
    soft_hash = _body_hash(soft) if soft else ""

    facts = []
    nbytes = 0
    for iu, r in results.items():
        if iu == sentinel_url: continue
        nbytes += int(r.get("content_length") or 0)
        status = r.get("status_code")
        bh = _body_hash(r)
        if status and status < 400 and not (bh and bh == soft_hash):
            facts.append(make_fact(FactType.ENDPOINT, r.get("url"), provenance=[obs.id]))

    cost = CostVector(requests=total_requests, bytes_=nbytes, wall_ms=total_wall, alerts={}, responses=responses)
    if soft is None:
        print("  [WARN] sentinel khong lay duoc dap an that -> loc soft-404 vo hieu")
    if pending:
        print("  [WARN] con %d path chua resolve sau %d vong (van 429)" % (len(pending), rounds))
    print("  [INFO] tong %d request qua %d vong (retry do back-pressure)" % (total_requests, rounds))
    return facts, cost, obs

if __name__ == "__main__":
    import sys
    HERE = os.path.dirname(__file__)
    sys.path.insert(0, os.path.join(HERE,"..",".."))
    from reconf.schema import Action
    from reconf.schema.evidence import lineage_ratio
    from reconf.gateway.gateway import Gateway
    from reconf.telemetry import collect_ids_alerts, collect_waf_alerts

    eve = os.path.join(HERE,"..","..","..","range","gen","build","suricata","logs","eve.json")
    def ids_lines():
        if not os.path.exists(eve): return []
        with open(eve, encoding="utf-8") as f: return f.readlines()
    def waf_since(container, since_iso):
        try:
            p = subprocess.run(["docker","logs","--since",since_iso,container],
                               capture_output=True, text=True, timeout=20)
            return collect_waf_alerts((p.stdout + p.stderr).splitlines())
        except Exception:
            return {}

    gw = Gateway(allow_domains=["example.lab"], allow_cidrs=["10.10.0.0/24"],
                 budget={"requests":100}, killfile="KILL")

    for tgt in ["www.example.lab","admin.example.lab"]:
        n0 = len(ids_lines())
        t0 = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        action = Action(name="http_probe", adapter="httpx", target=tgt,
                        params={"resolver":"10.10.0.53","network":"range_net"},
                        expected_evidence=[FactType.TECHNOLOGY, FactType.SERVICE],
                        side_effects="none", tool_digest=HTTPX_IMAGE, timeout_s=30)
        decision, result = gw.execute(action, run_http_probe)
        facts, cost, obs = result
        time.sleep(3)
        ids_fp = collect_ids_alerts(ids_lines()[n0:])
        waf_fp = waf_since("www", t0) if tgt.startswith("www") else {}
        print("=== probe", tgt, "===")
        print("decision:", decision.allow, decision.reason)
        print("cost: requests=%d bytes=%d wall_ms=%d" % (cost.requests, cost.bytes_, cost.wall_ms))
        print("lineage:", lineage_ratio(facts))
        for f in facts:
            print("  fact:", f.type.value, f.value, "attrs=", f.attributes, "prov=", f.provenance)
        print("FOOTPRINT ids:", ids_fp)
        print("FOOTPRINT waf:", waf_fp)

    print("##### CONTENT DISCOVERY #####")
    from reconf.wet_slice import load_wordlist
    wl = load_wordlist("content_discovery.txt")
    for tgt in ["www.example.lab","admin.example.lab"]:
        n0 = len(ids_lines())
        t0 = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        action = Action(name="content_discovery", adapter="httpx", target=tgt,
                        params={"wordlist": wl, "resolver":"10.10.0.53","network":"range_net","rate_per_min":60},
                        expected_evidence=[FactType.ENDPOINT],
                        side_effects="none", tool_digest=HTTPX_IMAGE, timeout_s=120)
        decision, result = gw.execute(action, run_content_discovery)
        facts, cost, obs = result
        time.sleep(3)
        ids_fp = collect_ids_alerts(ids_lines()[n0:])
        waf_fp = waf_since("www", t0) if tgt.startswith("www") else {}
        print("=== cd", tgt, "===")
        print("cost: requests=%d bytes=%d wall_ms=%d" % (cost.requests, cost.bytes_, cost.wall_ms))
        for f in facts:
            print("  endpoint:", f.value)
        print("FOOTPRINT ids:", ids_fp, " waf:", waf_fp)
