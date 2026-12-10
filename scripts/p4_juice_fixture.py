"""Fixture Juice Shop (P4: t04-s1 Juice chet 19 lan 'JavaScript heap out of memory' khi cd_generic/cd_backup_config).
Mang Docker INTERNAL rieng (p4fx_*), Juice dung digest + env + mem_limit cua build/t04-s1, request gui bang CHINH
attack_worker.py (tuan tu, nhu run) tu container python; KHONG qua proxy (loi o Juice). Khong dang nhap, khong khai thac.

    python scripts/p4_juice_fixture.py replay cd_generic [--heap MB] [--reps 3]
    python scripts/p4_juice_fixture.py bisect cd_generic          # chia doi danh sach tren Juice SACH moi lan

Do sau moi lo: heap V8 tu /metrics cua Juice (nodejs_heap_size_used_bytes, process_resident_memory_bytes) +
docker stats + Juice con song khong (exit code). Ket qua: exports/p4/diag/juice_fixture.json (noi them).
"""
import json, os, re, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.lib import hostenv as HE  # noqa: E402
from reconf.lib import resources as RS, runner as RN, storage as ST  # noqa: E402

NET, JS, PROBE = "p4fx_net", "p4fx_juice", "p4fx_probe"
SUBNET, JS_IP = "10.99.0.0/24", "10.99.0.20"
OUT = os.path.join(ROOT, "exports", "p4", "diag", "juice_fixture.json")
CHUNK = 250


def sh(a, check=False, **kw):
    return subprocess.run(a, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check, **kw)


def svc():
    import yaml
    return yaml.safe_load(open(os.path.join(ROOT, "build", "t04-s1", "docker-compose.yml"), encoding="utf-8"))[
        "services"]["v2_shop"]


def down():
    sh(["docker", "rm", "-f", JS, PROBE])
    sh(["docker", "network", "rm", NET])


def up(heap=None, work=None, mem=None):
    down()
    s = svc()
    env = dict(s.get("environment") or {})
    if heap:
        env["NODE_OPTIONS"] = f"--max-old-space-size={heap}"
    sh(["docker", "network", "create", "--internal", "--subnet", SUBNET, NET], check=True)
    sh(["docker", "run", "-d", "--name", JS, "--network", NET, "--ip", JS_IP, "--memory", mem or s.get("mem_limit", "2g"),
        "--ulimit", "core=1"] + sum((["-e", f"{k}={v}"] for k, v in env.items()), []) + [s["image"]], check=True)
    sh(["docker", "run", "-d", "--name", PROBE, "--network", NET, *HE.user_args(), "-v", os.path.join(ROOT, "scripts") + ":/w:ro",
        "-v", work + ":/o", RN.PYIMG, "sleep", "infinity"], check=True)
    port = int(env.get("PORT", 3000))
    t0 = time.monotonic()
    while time.monotonic() - t0 < 180:
        if metrics(port).get("heap_mib"):
            time.sleep(5)
            return port, round(time.monotonic() - t0, 1)
        time.sleep(2)
    raise RuntimeError("juice khong len")


def metrics(port):
    """Heap/RSS tu /metrics cua Juice (1 request cua fixture, khong thuoc lo do)."""
    code = ("import urllib.request\ntry:\n print(urllib.request.urlopen('http://%s:%d/metrics',timeout=10).read()"
            ".decode())\nexcept Exception as e: print('ERR',e)" % (JS_IP, port))
    t = sh(["docker", "exec", PROBE, "python", "-c", code]).stdout
    g = lambda n: re.search(r"^%s(?:\{[^}]*\})? ([0-9.e+]+)$" % n, t, re.M)  # noqa: E731
    out = {}
    for k, n in (("heap_mib", "nodejs_heap_size_used_bytes"), ("heap_total_mib", "nodejs_heap_size_total_bytes"),
                 ("rss_mib", "process_resident_memory_bytes")):
        m = g(n)
        if m:
            out[k] = round(float(m.group(1)) / 2 ** 20, 1)
    return out


def alive():
    r = sh(["docker", "inspect", "-f", "{{.State.Status}}|{{.State.ExitCode}}|{{.State.OOMKilled}}", JS]).stdout.strip()
    st, code, oom = (r.split("|") + ["", "", ""])[:3]
    return {"status": st, "exit_code": code, "oom_killed": oom == "true"}


def send(paths, port, work, tag, rate=None):
    spec = {"kind": "http", "cap": len(paths), "rate": rate, "requests": [
        {"rid": p, "scheme": "http", "connect": JS_IP, "port": port, "path": p, "host": "orders.example.lab:8000"}
        for p in paths]}
    json.dump(spec, open(os.path.join(work, f"{tag}.spec.json"), "w", encoding="utf-8"))
    t0 = time.monotonic()
    sh(["docker", "exec", PROBE, "python", "/w/attack_worker.py", f"/o/{tag}.spec.json", f"/o/{tag}.res.json"],
       timeout=3600)
    res = json.load(open(os.path.join(work, f"{tag}.res.json"), encoding="utf-8"))
    st = {}
    for r in res["result"] or []:
        k = str(r["resp"].get("status"))
        st[k] = st.get(k, 0) + 1
    return {"sent": res["sent"], "status_counts": st, "target_down": res["target_down"], "rate": res.get("rate"),
            "s": round(time.monotonic() - t0, 1)}


def replay(wl, heap=None, reps=1, paths=None, mem=None, rate=None):
    """Gui danh sach theo lo CHUNK; do heap sau moi lo; dung khi Juice chet."""
    paths = paths or RS.load_wordlist(wl)
    work = tempfile.mkdtemp(prefix="p4fx_juice_", dir=RS.LAB_CACHE)
    port, boot = up(heap, work, mem)
    steps = [{"after": 0, **metrics(port), **alive()}]
    died = None
    try:
        for rep in range(reps):
            for i in range(0, len(paths), CHUNK):
                b = send(paths[i:i + CHUNK], port, work, f"r{rep}_{i}", rate)
                a = alive()
                m = metrics(port) if a["status"] == "running" else {}
                steps.append({"rep": rep, "after": i + len(paths[i:i + CHUNK]), "first": paths[i], **b, **m, **a})
                print(steps[-1], flush=True)
                if a["status"] != "running" or b["target_down"]:
                    died = {"rep": rep, "chunk_start": i, "chunk_first": paths[i], "chunk_last": paths[min(i + CHUNK,
                                                                                                         len(paths)) - 1]}
                    break
            if died:
                break
        logs = sh(["docker", "logs", "--tail", "40", JS]).stdout + sh(["docker", "logs", "--tail", "40", JS]).stderr
    finally:
        down()
    rec = {"kind": "replay", "wordlist": wl, "n_paths": len(paths), "heap_opt_mib": heap, "reps": reps, "mem": mem, "rate": rate,
           "boot_s": boot, "died": died, "steps": steps, "log_tail": logs[-3000:]}
    save(rec)
    return rec


def heap_growth(rec):
    s = [x for x in rec["steps"] if x.get("heap_mib")]
    return round(s[-1]["heap_mib"] - s[0]["heap_mib"], 1) if len(s) > 1 else None


def bisect(wl, thresh=150):
    """Juice SACH moi lan; giu nua lam heap tang > thresh MiB (hoac lam Juice chet)."""
    paths = RS.load_wordlist(wl)
    trail = []
    while len(paths) > 8:
        a, b = paths[:len(paths) // 2], paths[len(paths) // 2:]
        ra, rb = replay(wl, paths=a), replay(wl, paths=b)
        ga, gb = heap_growth(ra), heap_growth(rb)
        da, db = bool(ra["died"]), bool(rb["died"])
        trail.append({"n": len(paths), "a": [a[0], a[-1], ga, da], "b": [b[0], b[-1], gb, db]})
        print(trail[-1], flush=True)
        hot = [x for x, g, d in ((a, ga, da), (b, gb, db)) if d or (g or 0) > thresh]
        if len(hot) != 1:
            break                                  # ca hai nua cung tang (tich luy) hoac khong nua nao -> dung
        paths = hot[0]
    rec = {"kind": "bisect", "wordlist": wl, "result_paths": paths[:200], "n": len(paths), "trail": trail}
    save(rec)
    return rec


def save(rec):
    old = json.load(open(OUT, encoding="utf-8")) if os.path.exists(OUT) else []
    ST.write_json_atomic(OUT, old + [dict(rec, at=time.strftime("%Y-%m-%dT%H:%M:%S"))])


def main():
    a = sys.argv[1:]
    opt = lambda n, d: a[a.index(n) + 1] if n in a else d  # noqa: E731
    try:
        if a[0] == "replay":
            r = replay(a[1], heap=int(opt("--heap", 0)) or None, reps=int(opt("--reps", 1)), mem=opt("--mem", None),
                       rate=int(opt("--rate", 0)) or None)
            print(json.dumps({"died": r["died"], "heap_growth_mib": heap_growth(r)}))
        elif a[0] == "bisect":
            r = bisect(a[1])
            print(json.dumps({"n": r["n"], "paths": r["result_paths"][:40]}))
    finally:
        down()


if __name__ == "__main__":
    main()
