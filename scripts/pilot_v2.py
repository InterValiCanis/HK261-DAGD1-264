"""Pilot range v2 (P3): dung topology, do RAM/khoi dong, http_probe DUNG scheme/cong tung host:cong, oracle GT,
do phu route phia may chu, kiem khong co default route, don sach.

    python scripts/pilot_v2.py t01:1 t01:2 ... (mac dinh t01..t04 x seed 1,2)

Ket qua: exports/pilot_v2.json; GT + audit: exports/gt/<tXX>-s<N>/{gt.json,gt_audit.jsonl,coverage.json}
Vuot 5 GB RAM -> dung topology do va ghi lai. C: < 6 GB -> DUNG.
"""
import json, os, re, shutil, subprocess, sys, time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from v2 import generate as gen  # noqa: E402
from v2 import coverage as COV  # noqa: E402
from v2.gt import routes as R  # noqa: E402
from reconf.schema import Action  # noqa: E402
from reconf.lib import hostenv as HE  # noqa: E402
from reconf.gateway.gateway import Gateway  # noqa: E402
from reconf.actions.http_probe import run_http_probe  # noqa: E402
import gt_oracle  # noqa: E402

PROBER = "python@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612"  # python:3.12-alpine
PROBER_IP = "10.10.250.5"          # ngoai target_cidr
RAM_LIMIT_MIB = 5 * 1024
HEALTH_TIMEOUT_S = 600
MIN_FREE_C_GB = 6


def sh(args, check=True, **kw):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check, **kw)


def free_c_gb():
    """Chot dung luong (ten cu): Windows min(C:, du lieu, repo); Linux min(docker data-root, du lieu, repo)."""
    return HE.free_guard_gb()


def http_status(host, port, path="/", scheme="http", prober=None):
    """1 GET tu container prober (scripts/labhttp.py): status hoac None. KHONG theo redirect. prober: ten theo khe."""
    r = sh(["docker", "exec", prober or gen.Slot(0).c("prober"), "python", "/w/labhttp.py", scheme, host, str(port), path], check=False)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1]).get("status")
    except (ValueError, IndexError):
        return None


def http_fetch(host, port, path="/", scheme="http", prober=None, host_header=None, doc=False):
    """Nhu http_status nhung tra ca dict (status, location, body_head toi BODY_CAP 256 KiB; doc=True: DOC_CAP).
    Loi -> {"status": None}."""
    r = sh(["docker", "exec", prober or gen.Slot(0).c("prober"), "python", "/w/labhttp.py", scheme, host, str(port), path]
           + ([host_header] if host_header else []) + ["--doc" if doc else "--head"], check=False)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"status": None}


# Lam nong truoc oracle: app ghi log theo ngay (Juice Shop morgan -> logs/access.log.<ngay>) chi tao tep khi co request
# dau tien VA sau khi flush; oracle chay ngay sau khoe co the thay /support/logs rong -> GT lech giua 2 lan lap.
WARM_READY = {"juice-shop": ("/support/logs", "access.log")}   # app -> (duong dan, chuoi phai co trong than)
WARM_TIMEOUT_S = 90
WARM_POLL_S = 3
WARM_SETTLE_S = 5


def warm_up(m, prober=None, fetch=None, sleep=time.sleep, clock=time.monotonic):
    """1 GET "/" toi moi ung dung (moi (fqdn, port, scheme) trong endpoints), roi cho den khi app co log ngay da hien
    (WARM_READY), roi cho WARM_SETTLE_S. Chay TU container prober TRUOC mark0 -> nam ngoai do phu/chi phi/dau vet cua
    oracle va attacker. Het WARM_TIMEOUT_S ma app chua san sang -> RuntimeError (fail-fast: GT se khong on dinh)."""
    fetch = fetch or (lambda h, p, path, sc: http_fetch(h, p, path, sc, prober))
    eps = sorted({(e["fqdn"], e["port"], e["scheme"]) for e in m["endpoints"]})
    rec = {"requests": [], "ready": {}}
    for fq, port, sc in eps:
        rec["requests"].append({"url": f"{sc}://{fq}:{port}/", "status": fetch(fq, port, "/", sc).get("status")})
    role_app = {h["role"]: h["app"] for h in m.get("hosts", [])}
    serving = {}                                  # app -> endpoint PHUC VU noi dung (bo cong chi chuyen huong)
    for e in sorted(m["endpoints"], key=lambda e: (e["fqdn"], e["port"], e["scheme"])):
        app = role_app.get(e["role"])
        if app in WARM_READY and e.get("via") != "proxy-redirect":
            serving.setdefault(app, (e["fqdn"], e["port"], e["scheme"]))
    for app, (fq, port, sc) in sorted(serving.items()):
        path, needle = WARM_READY[app]
        t0, n = clock(), 0
        while True:
            n += 1
            r = fetch(fq, port, path, sc)
            rec["requests"].append({"url": f"{sc}://{fq}:{port}{path}", "status": r.get("status")})
            if r.get("status") == 200 and needle in (r.get("body_head") or ""):
                rec["ready"][app] = {"url": f"{sc}://{fq}:{port}{path}", "polls": n, "s": round(clock() - t0, 1)}
                break
            if clock() - t0 >= WARM_TIMEOUT_S:
                raise RuntimeError(f"warm_up: {app} {sc}://{fq}:{port}{path} chua co '{needle}' sau {WARM_TIMEOUT_S}s"
                                   f" (status cuoi {r.get('status')})")
            sleep(WARM_POLL_S)
    sleep(WARM_SETTLE_S)
    rec["n_requests"] = len(rec["requests"])
    return rec


def mem_mib(s):
    v, unit = re.match(r"([\d.]+)\s*([KMG]i?B|B)", s.strip()).groups()
    return float(v) * {"B": 1 / 2**20, "KiB": 1 / 1024, "KB": 1 / 1024, "MiB": 1, "MB": 1, "GiB": 1024, "GB": 1024}[unit]


def stats(cf):
    ids = sh(["docker", "compose", "-f", cf, "ps", "-q"]).stdout.split()
    r = sh(["docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.MemUsage}}"] + ids)
    return {ln.split("|")[0]: round(mem_mib(ln.split("|")[1].split("/")[0]), 1) for ln in r.stdout.splitlines() if ln}


def wait_healthy(m, t0):
    """Moi endpoint (dung scheme) tra status line HTTP khong phai 502/503/504 + job seed WordPress exit 0."""
    pending = {(e["fqdn"], e["port"], e["scheme"]) for e in m["endpoints"]}
    seeds = [s["container"] for s in m["sidecars"] if s["kind"] == "wp_seed"]
    last = {}
    while time.monotonic() - t0 < HEALTH_TIMEOUT_S:
        for fq, port, scheme in sorted(pending):
            st = http_status(fq, port, "/", scheme)
            last[f"{scheme}://{fq}:{port}"] = st
            if st is not None and st not in (502, 503, 504):
                pending.discard((fq, port, scheme))
        done_seeds = True
        for c in seeds:
            state = sh(["docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", c], check=False).stdout.split()
            if state[:1] != ["exited"]:
                done_seeds = False
            elif state[1] != "0":
                raise RuntimeError(f"{c} exit {state[1]}: " + sh(["docker", "logs", "--tail", "8", c], check=False).stdout[-600:])
        if not pending and done_seeds:
            return last
        time.sleep(1)
    raise RuntimeError(f"khong healthy sau {HEALTH_TIMEOUT_S}s: con {sorted(pending)} last={last}")


# ---------------------------------------------------------------- access log -> ban ghi request
def _lines(path, start=0):
    if not os.path.exists(path):
        return [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    return lines[start:], len(lines)


def log_marks(out):
    return {"proxy": _lines(os.path.join(out, "logs", "proxy", "access.log"))[1],
            "zeek": len([ln for ln in _lines(os.path.join(out, "zeek", "logs", "http.log"))[0] if not ln.startswith("#")]),
            "since": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}


def collect_records(m, out, start=None, until=None):
    """Ban ghi (method, scheme, host, port, target) tu proxy log + Zeek http.log + log app truy cap truc tiep."""
    start = start or {"proxy": 0, "zeek": 0, "since": None}
    until = until or {}
    recs = []
    pl, _ = _lines(os.path.join(out, "logs", "proxy", "access.log"), start["proxy"])
    if "proxy" in until:
        pl = pl[:max(0, until["proxy"] - start["proxy"])]
    p = m["proxy"]
    if p["app"] == "nginx":
        recs += list(COV.parse_nginx_json(pl))
    elif p["app"] == "caddy":
        recs += list(COV.parse_caddy_json(pl))
    else:
        eps = {("web" if x == 80 else "websecure" if x == 443 else f"p{x}"): ("https" if x in p["tls_listen"] else "http", x)
               for x in p["listen"]}
        eps["traefik"] = ("http", 8080)
        recs += list(COV.parse_traefik_json(pl, eps))
    zl, _ = _lines(os.path.join(out, "zeek", "logs", "http.log"), 0)
    header = [ln for ln in zl if ln.startswith("#")]
    body = [ln for ln in zl if not ln.startswith("#")][start["zeek"]:until.get("zeek")]
    direct_ips = {h["ip"] for h in m["hosts"] if h["net"] == "front"}
    if p["app"] == "caddy":
        # log Caddy khong co cong listener (host = Host header, client khong gui ':cong') -> parse_caddy_json gan
        # 80/443; Zeek thay cong that (id.resp_p) cho HTTP thuong toi proxy -> bo sung (Q6, loi quy origin t03)
        direct_ips.add(p["ip"])
    recs += list(COV.parse_zeek_http(header + body, only_resp=direct_ips))
    for h in m["hosts"]:
        if h["net"] != "front" or len(h["dns"]) != 1:
            continue                       # app sau proxy: da co proxy log; nhieu ten/cong (minio): dung Zeek
        args = ["docker", "logs"]
        if start.get("since"):
            args += ["--since", start["since"]]
        if until.get("since"):
            args += ["--until", until["since"]]
        lg = sh(args + [h["container"]], check=False)
        g = h["dns"][0]
        for meth, target in COV.parse_app_log((lg.stdout + lg.stderr).splitlines()):
            for pn in g["ports"]:
                recs.append((meth, "http", g["fqdn"], h["ports"][pn], target))
    return recs


def run_coverage(m, gt, out, start=None, until=None):
    origins = [R.origin_key(o) for o in R.origins(m)]
    touched = COV.touched_set(collect_records(m, out, start, until), origins)
    pats = R.coverage_patterns(m, [f for f in gt["facts"] if f["type"] == "endpoint"])
    cov = COV.coverage(touched, pats)
    cov["touched_unique"] = len(touched)
    return cov, sorted(touched)


# ---------------------------------------------------------------- pilot
def pilot(tid, seed):
    res = {"template": tid, "seed": seed, "free_c_gb_before": free_c_gb()}
    if res["free_c_gb_before"] < MIN_FREE_C_GB:
        res["status"] = f"DUNG: C: con {res['free_c_gb_before']} GB < {MIN_FREE_C_GB}"
        return res
    out, m, h = gen.build(tid, seed)
    res["manifest_sha256"] = h
    res["summary"] = gen.summary(m)
    cf = os.path.join(out, "docker-compose.yml")
    roe = json.load(open(os.path.join(out, "roe.json"), encoding="utf-8"))
    try:
        t0 = time.monotonic()
        sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"])
        sh(["docker", "run", "-d", "--name", "v2_prober", "--cap-drop", "NET_RAW", *HE.user_args(), "-v", os.path.join(ROOT, "scripts") + ":/w:ro",
            "--network", "range_net", "--ip", PROBER_IP, "--dns", m["dns"]["ip"], PROBER, "sleep", "infinity"])
        res["network_internal"] = {n: json.loads(sh(["docker", "network", "inspect", n]).stdout)[0]["Internal"]
                                   for n in (gen.NETWORK_NAME, gen.BACKEND_NAME)}
        res["health_last"] = wait_healthy(m, t0)
        res["startup_s"] = round(time.monotonic() - t0, 1)
        time.sleep(30)
        mem = stats(cf)
        res["ram_mib_total"] = round(sum(mem.values()), 1)
        res["ram_mib"] = mem
        if res["ram_mib_total"] > RAM_LIMIT_MIB:
            res["status"] = f"VUOT {RAM_LIMIT_MIB} MiB"
            return res
        route = sh(["docker", "exec", "v2_prober", "ip", "route"]).stdout
        res["prober_routes"] = route.strip().splitlines()
        res["no_default_route"] = "default" not in route
        # ---- http_probe dung scheme/cong cua tung host:cong (qua Gateway, ROE cua build)
        res["warmup"] = warm_up(m, "v2_prober")   # truoc mark0: ngoai do phu; log ngay cua app da co
        mark0 = log_marks(out)
        from reconf.lib import library as L
        gw = Gateway(roe["allow_domains"], roe["allow_cidrs"], deny_ips=L.deny_ips_of(m), budget={"requests": 1000},
                     killfile=os.path.join(out, "KILL"), passive_sources=roe["passive_sources"])
        probes = []
        for e in m["endpoints"]:
            a = Action(name="http_probe", adapter="httpx", target=e["fqdn"], timeout_s=60,
                       params={"resolver": roe["resolver"], "network": roe["network"], "port": e["port"],
                               "scheme": e["scheme"]})
            d, r = gw.execute(a, run_http_probe)
            row = {"endpoint": f"{e['scheme']}://{e['fqdn']}:{e['port']}", "via": e["via"], "decision": d.reason}
            if r:
                facts, cost, obs = r
                gw.charge({"requests": cost.requests})
                row.update({"responses": cost.responses, "facts": sorted(f"{f.type.value}:{f.value}" for f in facts),
                            "redirect_candidates": [c["location"] for c in obs.candidates]})
            probes.append(row)
        res["probes"] = probes
        res["probe_requests"] = gw.spent.get("requests")
        time.sleep(12)                     # cho Zeek ghi http.log
        mark1 = log_marks(out)
        ct = m["passive_sources"][0]
        res["ct_status"] = http_status(ct["fqdn"], 80, ct["path"])
        res["ct_denied_for_active"] = gw.authorize(Action(name="http_probe", adapter="httpx", target=ct["fqdn"])).reason
        # ---- oracle GT
        gt, audit_path = gt_oracle.run(out)
        res["gt_counts"] = gt["counts"]
        res["oracle"] = gt["oracle"]
        time.sleep(12)
        # ---- do phu route: pha probe (chi http_probe) va toan bo run (probe + oracle)
        cov_probe, touched_probe = run_coverage(m, gt, out, mark0, mark1)
        cov_all, _ = run_coverage(m, gt, out, mark0, None)
        res["coverage_probe"] = {k: cov_probe[k] for k in ("covered", "total", "ratio", "touched_unique")}
        res["coverage_with_oracle"] = {k: cov_all[k] for k in ("covered", "total", "ratio", "touched_unique")}
        edir = os.path.join(ROOT, "exports", "gt", f"{tid}-s{seed}")
        os.makedirs(edir, exist_ok=True)
        shutil.copy(os.path.join(out, "gt.json"), edir)
        shutil.copy(audit_path, edir)
        with open(os.path.join(edir, "coverage.json"), "w", encoding="utf-8") as fh:
            json.dump({"probe": cov_probe, "probe_touched": touched_probe, "with_oracle": cov_all}, fh, indent=1)
        res["status"] = "ok"
    except Exception as ex:
        import traceback
        res["status"] = "error"
        res["error"] = (traceback.format_exc()[-1500:] + (getattr(ex, "stderr", "") or "")[-800:])
    finally:
        sh(["docker", "rm", "-f", "v2_prober", gt_oracle.NAME], check=False)
        sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)
        left = sh(["docker", "ps", "-a", "--filter", "name=v2_", "-q"]).stdout.split()
        nets = sh(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.split()
        res["clean"] = not left and gen.NETWORK_NAME not in nets and gen.BACKEND_NAME not in nets
        res["free_c_gb_after"] = free_c_gb()
    return res


def main():
    pairs = [(a.split(":")[0], int(a.split(":")[1])) for a in sys.argv[1:]] or \
            [(t, s) for t in ("t01", "t02", "t03", "t04") for s in (1, 2)]
    path = os.path.join(ROOT, "exports", "pilot_v2.json")
    allres = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else []
    allres = [x for x in allres if "summary" in x]        # bo ket qua P2 (dinh dang cu)
    for tid, seed in pairs:
        print(f"== {tid} s{seed}", flush=True)
        r = pilot(tid, seed)
        print(json.dumps({k: r.get(k) for k in ("status", "startup_s", "ram_mib_total", "no_default_route", "clean",
                                                 "gt_counts", "oracle", "coverage_probe", "coverage_with_oracle",
                                                 "error")}, default=str), flush=True)
        allres = [x for x in allres if (x["template"], x["seed"]) != (tid, seed)] + [r]
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(sorted(allres, key=lambda x: (x["template"], x["seed"])), fh, indent=1)
        if r["status"].startswith("DUNG"):
            break


if __name__ == "__main__":
    main()
