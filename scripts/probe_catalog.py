"""Do tai nguyen tung app trong catalog, CHAY RIENG LE tren mang internal (khong default route, khong ra Internet).

Moi app: tao mang internal -> chay app (+ phu thuoc) -> cho healthy (HTTP status line qua nc, KHONG theo redirect)
-> do: kich thuoc image, thoi gian toi healthy, RAM idle sau 60 s (docker stats --no-stream) -> go sach.
App loi: ghi loi, chuyen app ke. Ket qua: exports/catalog_probe.json + .csv
Dung: python scripts/probe_catalog.py [app ...] [--idle=60]
"""
import csv, json, os, re, secrets, subprocess, sys, time
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NET, SUBNET = "catalog_probe", "10.77.0.0/24"
PROBER = "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
HEALTH_TIMEOUT_S = 300


def sh(args, check=True, **kw):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check, **kw)


def load_catalog():
    with open(os.path.join(ROOT, "range", "catalog.yaml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)["apps"]


def http_status(host, port, path):
    """1 request GET qua nc tu container prober; tra ve status code (int) hoac None. Khong theo redirect.
    Giu stdin mo 1 s: Node (Juice Shop) dong socket ngay khi nhan FIN half-close tu nc."""
    req = f"GET {path} HTTP/1.1\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n"
    r = sh(["docker", "exec", "cat_prober", "sh", "-c",
            f"(printf '{req}'; sleep 1) | nc -w 3 {host} {port} | head -1"], check=False)
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", r.stdout.strip())
    return int(m.group(1)) if m else None


def mem_mib(s):
    v, unit = re.match(r"([\d.]+)\s*([KMG]i?B|B)", s.strip()).groups()
    return float(v) * {"B": 1 / 2**20, "KiB": 1 / 1024, "KB": 1 / 1024, "MiB": 1, "MB": 1, "GiB": 1024, "GB": 1024}[unit]


def stats_mib(names):
    r = sh(["docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.MemUsage}}"] + names)
    return {ln.split("|")[0]: round(mem_mib(ln.split("|")[1].split("/")[0]), 1) for ln in r.stdout.splitlines() if ln}


def image_size_mb(image):
    return round(int(sh(["docker", "image", "inspect", "-f", "{{.Size}}", image]).stdout.strip()) / 1e6, 1)


def run_container(name, image, env=None, args=None, alias=None):
    cmd = ["docker", "run", "-d", "--name", name, "--network", NET, "--memory", "2g"]
    if alias: cmd += ["--network-alias", alias]
    for k, v in (env or {}).items(): cmd += ["-e", f"{k}={v}"]
    cmd.append(image)
    sh(cmd + list(args or []))


def teardown(names):
    if names: sh(["docker", "rm", "-f", "-v"] + names, check=False)


def fill(v, secrets_):
    return v.format(**secrets_) if isinstance(v, str) else v


def probe(app_id, app, idle_s):
    pr = app["probe"]
    sec = {"pw": secrets.token_hex(12)}
    containers = []
    res = {"app": app_id, "image": app["image"], "version": app["version"], "license": app["license"]}
    try:
        res["size_mb"] = image_size_mb(app["image"]) + sum(image_size_mb(d["image"]) for d in pr.get("deps", []))
        t0 = time.monotonic()
        for d in pr.get("deps", []):
            n = "cat_" + d["name"]
            run_container(n, d["image"], {k: fill(v, sec) for k, v in d.get("env", {}).items()}, d.get("args"), d["name"])
            containers.append(n)
        n = "cat_" + app_id
        run_container(n, app["image"], {k: fill(v, sec) for k, v in pr.get("env", {}).items()}, pr.get("args"), "app")
        containers.append(n)
        ok_codes = set(pr.get("ok", [200]))
        last = None
        while time.monotonic() - t0 < HEALTH_TIMEOUT_S:
            last = http_status("app", pr["port"], pr.get("path", "/"))
            if last in ok_codes: break
            st = sh(["docker", "inspect", "-f", "{{.State.Status}}", n]).stdout.strip()
            if st not in ("running", "created"):
                raise RuntimeError(f"container {st}: " + sh(["docker", "logs", "--tail", "5", n], check=False).stderr[-400:])
            time.sleep(0.5)
        else:
            raise RuntimeError(f"khong healthy sau {HEALTH_TIMEOUT_S}s (status cuoi={last})")
        res["time_to_healthy_s"] = round(time.monotonic() - t0, 1)
        res["health"] = f"GET :{pr['port']}{pr.get('path', '/')} -> {last}"
        for extra in pr.get("extra_ports", []):
            res.setdefault("extra", []).append(f":{extra['port']}{extra.get('path', '/')} -> "
                                               f"{http_status('app', extra['port'], extra.get('path', '/'))}")
        time.sleep(idle_s)
        mem = stats_mib(containers)
        res["idle_ram_mib"] = round(sum(mem.values()), 1)
        res["idle_ram_detail"] = mem
        res["status"] = "ok"
    except Exception as e:  # ghi loi va tiep tuc
        res["status"] = "error"
        res["error"] = (str(e) + " " + (getattr(e, "stderr", None) or ""))[:500]
    finally:
        teardown(containers)
    return res


def main():
    idle_s = next((int(a.split("=")[1]) for a in sys.argv if a.startswith("--idle=")), 60)
    only = [a for a in sys.argv[1:] if not a.startswith("--")]
    cat = load_catalog()
    sh(["docker", "network", "rm", NET], check=False)
    sh(["docker", "network", "create", "--internal", "--subnet", SUBNET, NET])
    assert sh(["docker", "network", "inspect", "-f", "{{.Internal}}", NET]).stdout.strip() == "true"
    sh(["docker", "run", "-d", "--name", "cat_prober", "--network", NET, PROBER, "sleep", "infinity"])
    # kiem tra khong co default route tu mang probe
    route = sh(["docker", "exec", "cat_prober", "ip", "route"]).stdout
    assert "default" not in route, route
    out = []
    try:
        for app_id, app in cat.items():
            if only and app_id not in only: continue
            if "probe" not in app: continue
            print(f"[{app_id}] ...", flush=True)
            r = probe(app_id, app, idle_s)
            print("   ", {k: r.get(k) for k in ("status", "time_to_healthy_s", "idle_ram_mib", "size_mb", "health", "extra", "error")}, flush=True)
            out.append(r)
    finally:
        teardown(["cat_prober"])
        sh(["docker", "network", "rm", NET], check=False)
    os.makedirs(os.path.join(ROOT, "exports"), exist_ok=True)
    path = os.path.join(ROOT, "exports", "catalog_probe")
    prev = {}
    if only and os.path.exists(path + ".json"):
        with open(path + ".json", encoding="utf-8") as fh:
            prev = {r["app"]: r for r in json.load(fh)}
    prev.update({r["app"]: r for r in out})
    rows = [prev[k] for k in cat if k in prev]
    with open(path + ".json", "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=1)
    cols = ["app", "image", "version", "license", "size_mb", "time_to_healthy_s", "idle_ram_mib", "status", "health", "error"]
    with open(path + ".csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols, extrasaction="ignore")
        w.writeheader(); w.writerows(rows)


if __name__ == "__main__":
    main()
