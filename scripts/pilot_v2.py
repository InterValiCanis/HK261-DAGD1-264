"""Pilot range v2: dung topology tu bo sinh, do RAM/khoi dong, chay adapter http_probe (CHI probe) vao moi host:port.

    python scripts/pilot_v2.py t01:1 t01:2 t02:1 ...

Moi cap: sinh build -> compose up -> cho healthy -> RAM tong (docker stats) + thoi gian khoi dong
-> http_probe qua Gateway (ROE cua build) cho moi endpoint trong manifest -> kiem khong co default route
-> compose down -v. Vuot 5 GB RAM -> dung topology do va ghi lai. Ket qua: exports/pilot_v2.json
"""
import json, os, re, shutil, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from v2 import generate as gen  # noqa: E402
from reconf.schema import Action  # noqa: E402
from reconf.gateway.gateway import Gateway  # noqa: E402
from reconf.actions.http_probe import run_http_probe, HTTPX_IMAGE  # noqa: E402

PROBER = "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
PROBER_IP = "10.10.250.5"          # ngoai target_cidr
RAM_LIMIT_MIB = 5 * 1024
HEALTH_TIMEOUT_S = 600
MIN_FREE_C_GB = 6


def sh(args, check=True, **kw):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check, **kw)


def free_c_gb():
    return round(shutil.disk_usage("C:\\").free / 2**30, 2)


def http_status(host, port, path="/"):
    req = f"GET {path} HTTP/1.1\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n"
    r = sh(["docker", "exec", "v2_prober", "sh", "-c", f"(printf '{req}'; sleep 1) | nc -w 3 {host} {port} | head -1"], check=False)
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", r.stdout.strip())
    return int(m.group(1)) if m else None


def mem_mib(s):
    v, unit = re.match(r"([\d.]+)\s*([KMG]i?B|B)", s.strip()).groups()
    return float(v) * {"B": 1 / 2**20, "KiB": 1 / 1024, "KB": 1 / 1024, "MiB": 1, "MB": 1, "GiB": 1024, "GB": 1024}[unit]


def project_containers(cf):
    ids = sh(["docker", "compose", "-f", cf, "ps", "-a", "-q"]).stdout.split()
    return ids


def stats(ids):
    r = sh(["docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.MemUsage}}"] + ids)
    return {ln.split("|")[0]: round(mem_mib(ln.split("|")[1].split("/")[0]), 1) for ln in r.stdout.splitlines() if ln}


def wait_healthy(m, cf, t0):
    """Moi endpoint tra status line HTTP (khong 502/503/504 qua proxy) + job seed WordPress exit 0."""
    pending = {(e["fqdn"], e["port"]) for e in m["endpoints"]}
    seeds = [s["container"] for s in m["sidecars"] if s["kind"] == "wp_seed"]
    last = {}
    while time.monotonic() - t0 < HEALTH_TIMEOUT_S:
        for fq, port in sorted(pending):
            st = http_status(fq, port)
            last[f"{fq}:{port}"] = st
            if st is not None and st not in (502, 503, 504):
                pending.discard((fq, port))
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


def exact_check(m, e):
    """Bo sung (khong phai adapter): httpx dung DUNG scheme+cong cua endpoint (-no-fallback-scheme), khong theo redirect.
    Adapter http_probe hien tai de httpx thu HTTPS truoc du input la http:// (ghi nhan cho P4)."""
    url = f"{e['scheme']}://{e['fqdn']}:{e['port']}"
    r = sh(["docker", "run", "--rm", "--network", "range_net", "--dns", m["dns"]["ip"], HTTPX_IMAGE,
            "-u", url, "-json", "-silent", "-duc", "-no-fallback-scheme", "-location"], check=False, timeout=60)
    for ln in r.stdout.splitlines():
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError:
            continue
        return {"url": url, "status": rec.get("status_code"), "location": rec.get("location"),
                "server": rec.get("webserver")}
    return {"url": url, "status": None}


def https_check(m, e):
    """Bo sung (khong phai adapter): httpx https:// toi cong 443 de xac nhan TLS bang cert lab CA. Khong theo redirect."""
    r = sh(["docker", "run", "--rm", "--network", "range_net", "--dns", m["dns"]["ip"], HTTPX_IMAGE,
            "-u", f"https://{e['fqdn']}", "-json", "-silent", "-duc", "-tls-grab"], check=False, timeout=60)
    for ln in r.stdout.splitlines():
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError:
            continue
        tls = rec.get("tls") or {}
        return {"status": rec.get("status_code"), "subject_an": tls.get("subject_an"), "issuer_cn": tls.get("issuer_cn")}
    return {"status": None}


def pilot(tid, seed):
    res = {"template": tid, "seed": seed, "free_c_gb_before": free_c_gb()}
    if res["free_c_gb_before"] < MIN_FREE_C_GB:
        res["status"] = f"DUNG: C: con {res['free_c_gb_before']} GB < {MIN_FREE_C_GB}"
        return res
    out, m, h = gen.build(tid, seed)
    res["manifest_sha256"] = h
    cf = os.path.join(out, "docker-compose.yml")
    roe = json.load(open(os.path.join(out, "roe.json"), encoding="utf-8"))
    try:
        t0 = time.monotonic()
        sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"])
        sh(["docker", "run", "-d", "--name", "v2_prober", "--network", "range_net", "--ip", PROBER_IP,
            "--dns", m["dns"]["ip"], PROBER, "sleep", "infinity"])
        net = json.loads(sh(["docker", "network", "inspect", "range_net"]).stdout)[0]
        res["network_internal"] = net["Internal"]
        res["health_last"] = wait_healthy(m, cf, t0)
        res["startup_s"] = round(time.monotonic() - t0, 1)
        time.sleep(30)
        ids = project_containers(cf)
        mem = stats(ids)
        res["ram_mib_total"] = round(sum(mem.values()), 1)
        res["ram_mib"] = mem
        if res["ram_mib_total"] > RAM_LIMIT_MIB:
            res["status"] = f"VUOT {RAM_LIMIT_MIB} MiB"
            return res
        route = sh(["docker", "exec", "v2_prober", "ip", "route"]).stdout
        res["prober_routes"] = route.strip().splitlines()
        res["no_default_route"] = "default" not in route
        gw = Gateway(roe["allow_domains"], roe["allow_cidrs"], budget={"requests": 1000},
                     killfile=os.path.join(out, "KILL"), passive_sources=roe["passive_sources"])
        probes = []
        for e in m["endpoints"]:
            a = Action(name="http_probe", adapter="httpx", target=e["fqdn"], timeout_s=60,
                       params={"resolver": roe["resolver"], "network": roe["network"], "port": e["port"]})
            d, r = gw.execute(a, run_http_probe)
            row = {"endpoint": f"{e['fqdn']}:{e['port']}", "via": e["via"], "decision": d.reason}
            if r:
                facts, cost, obs = r
                gw.charge({"requests": cost.requests})
                row.update({"responses": cost.responses, "facts": sorted(f"{f.type.value}:{f.value}" for f in facts),
                            "redirect_candidates": [c["location"] for c in obs.candidates]})
            row["exact"] = exact_check(m, e)
            if e["port"] == 443:
                row["https_check"] = https_check(m, e)
            probes.append(row)
        res["probes"] = probes
        # nguon thu dong: CT JSON truy cap duoc (bang prober, khong qua adapter chu dong)
        ct = m["passive_sources"][0]
        res["ct_status"] = http_status(ct["fqdn"], 80, ct["path"])
        res["ct_denied_for_active"] = gw.authorize(Action(name="http_probe", adapter="httpx", target=ct["fqdn"])).reason
        res["status"] = "ok"
    except Exception as ex:
        res["status"] = "error"
        res["error"] = str(ex)[:1500] + (getattr(ex, "stderr", "") or "")[-800:]
    finally:
        sh(["docker", "rm", "-f", "v2_prober"], check=False)
        sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)
        left = sh(["docker", "ps", "-a", "--filter", "name=v2_", "-q"]).stdout.split()
        res["clean"] = not left and not sh(["docker", "network", "ls", "-q", "--filter", "name=^range_net$"]).stdout.strip()
        res["free_c_gb_after"] = free_c_gb()
    return res


def main():
    pairs = [(a.split(":")[0], int(a.split(":")[1])) for a in sys.argv[1:]] or \
            [(t, s) for t in ("t01", "t02", "t03") for s in (1, 2)]
    path = os.path.join(ROOT, "exports", "pilot_v2.json")
    allres = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else []
    for tid, seed in pairs:
        print(f"== {tid} s{seed}", flush=True)
        r = pilot(tid, seed)
        print(json.dumps({k: r.get(k) for k in ("status", "startup_s", "ram_mib_total", "no_default_route", "clean",
                                                 "ct_status", "error")}), flush=True)
        for p in r.get("probes", []):
            print("   ", p, flush=True)
        allres = [x for x in allres if (x["template"], x["seed"]) != (tid, seed)] + [r]
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(sorted(allres, key=lambda x: (x["template"], x["seed"])), fh, indent=1)
        if r["status"].startswith("DUNG"):
            break


if __name__ == "__main__":
    main()
