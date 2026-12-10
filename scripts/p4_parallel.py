"""Lo song song P4 theo khe cach ly (reconf.lib.slot): moi run = 1 tien trinh `p4_run.py lib t:s --slot k --mode M`.

    python scripts/p4_parallel.py --slots 1,2 --mode ceiling --control t01:1 t01:2 t02:1 ...
    python scripts/p4_parallel.py merge --slots 1,2 --control t01:1        # (tu dong goi sau lo)

Cong vao truoc khi KHOI DONG run moi (run dang chay luon duoc chay xong):
  - FAIL-FAST: da co run status != ok (ke ca invalid_m4 do restart/OOM) -> khong khoi dong them;
  - RAM trong (Windows FreePhysicalMemory VA MemAvailable cua VM Docker) < RAM_GATE_GB -> cho;
  - o C:/D: < 6 GB + N x 65 MB -> dung (chot C: truoc moi action van nam trong p4_run).
Doi chung: bien the --control chay o khe khac khe canary (0); fact (type, value) sau khi anh xa IP ve khe 0 phai
BANG canary exports/p4/<v>/attacker_facts.json; lech >= 1 fact -> lo KHONG HOP LE.
Ket qua: exports/p4/parallel/batch.json (dong thoi gian, cong, mau RAM), exports/p4/slots/s<k>/<v>/ (dau ra theo khe);
merge: chep bien the thuong ve exports/p4/<v> + dong variants.json (doi chung giu o khe).
"""
import json, os, shutil, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.lib.slot import Slot  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402
from reconf.lib import hostenv as HE  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")
OUT = os.path.join(EXP, "parallel")
RAM_GATE_GB = 1.5
MIN_FREE_GB = 6
PER_RUN_GB = 65 / 1024
POLL_S = 10
MAX_IDLE_WAIT_S = 1800            # khong run nao dang chay ma cong RAM van dong qua lau -> DUNG


def sh(args):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")


def free_disk_gb(drive):
    return round(shutil.disk_usage(drive + ":\\").free / 2 ** 30, 2)


def win_free_gb():
    r = sh(["powershell", "-NoProfile", "-Command",
            "[int]((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory/1024)"])
    try:
        return round(int(r.stdout.strip().splitlines()[-1]) / 1024, 2)
    except (ValueError, IndexError):
        return None


def vm_avail_gb():
    r = sh(["wsl", "-d", "docker-desktop", "cat", "/proc/meminfo"])
    for ln in r.stdout.replace("\0", "").splitlines():
        if ln.startswith("MemAvailable:"):
            return round(int(ln.split()[1]) / 2 ** 20, 2)
    return None


def pagefile_mb():
    if not HE.IS_WIN:
        return None
    r = sh(["powershell", "-NoProfile", "-Command",
            "Get-CimInstance Win32_PageFileUsage | % { '' + $_.CurrentUsage + '|' + $_.PeakUsage }"])
    try:
        cur, peak = r.stdout.strip().splitlines()[-1].split("|")
        return {"current": int(cur), "peak": int(peak)}
    except (ValueError, IndexError):
        return None


def default_probe():
    """Windows: RAM Windows + VM docker-desktop, o C:/D:. Linux: RAM may chu (Docker native), o cua hostenv."""
    if HE.IS_WIN:
        return {"win": win_free_gb, "vm": vm_avail_gb, "C": lambda: free_disk_gb("C"), "D": lambda: free_disk_gb("D")}
    return {"host": HE.free_ram_gb, "disk": HE.free_guard_gb}


def gates(n_slots, probe=None):
    """-> (ok, ly_do, so_lieu). probe: ham thay the do dac (test)."""
    p = probe or default_probe()
    v = {k: f() for k, f in p.items()}
    need = MIN_FREE_GB + n_slots * PER_RUN_GB
    for d in ("C", "D", "disk"):
        if v.get(d) is not None and v[d] < need:
            return False, f"DUNG: {d}: con {v[d]} GB < {round(need, 2)}", v
    for k in ("win", "vm", "host"):
        if v.get(k) is not None and v[k] < RAM_GATE_GB:
            return False, f"CHO: RAM trong {k}={v[k]} GB < {RAM_GATE_GB}", v
    return True, "", v


def unmap_facts(path, slot):
    rows = json.load(open(path, encoding="utf-8"))
    return {(r["type"], slot.unmap_ip(r["value"]) if isinstance(r["value"], str) else r["value"]) for r in rows}


def control_check(v, k):
    """Fact cua doi chung (khe k) sau anh xa IP == canary (khe 0)."""
    sl = Slot(k)
    a = unmap_facts(os.path.join(EXP, v, "attacker_facts.json"), Slot(0))
    b = unmap_facts(os.path.join(sl.export_dir(EXP, v), "attacker_facts.json"), sl)
    return {"variant": v, "slot": k, "n_canary": len(a), "n_control": len(b), "equal": a == b,
            "only_canary": sorted(map(list, a - b))[:50], "only_control": sorted(map(list, b - a))[:50]}


def schedule(jobs, slots, launch, poll, gate, fail_fast=True, sleep=time.sleep, now=time.monotonic, log=print):
    """Lap lich thuan (test offline duoc): jobs = [(v, slot_rang_buoc|None)], launch(v,k)->handle, poll(h)->rc|None,
    gate()->(ok, ly_do, so_lieu). Tra ve (timeline, stopped_reason)."""
    free = list(slots)
    queue = list(jobs)
    running = {}
    timeline, stopped = [], None
    t0 = now()
    idle_since = None
    while queue or running:
        for k, (v, h, ts) in list(running.items()):
            rc = poll(h)
            if rc is not None:
                del running[k]
                free.append(k)
                timeline.append({"variant": v, "slot": k, "start_s": round(ts - t0, 1), "end_s": round(now() - t0, 1),
                                 "rc": rc})
                log(f"<< {v} khe {k} rc={rc} ({round(now() - ts)}s)")
                if rc != 0 and fail_fast and stopped is None:
                    stopped = f"FAIL-FAST: {v} rc={rc} -> khong khoi dong run moi"
                    log("!! " + stopped)
        if stopped and stopped.startswith(("FAIL-FAST", "DUNG")):
            queue = []
        launched = False
        if queue and free:
            ok, why, vals = gate()
            if not ok and why.startswith("DUNG"):
                stopped, queue = why, []
                log("!! " + why)
            elif not ok and not running:
                idle_since = idle_since if idle_since is not None else now()
                if now() - idle_since > MAX_IDLE_WAIT_S:
                    stopped, queue = f"DUNG: cong dong {MAX_IDLE_WAIT_S}s khi khong co run nao ({why})", []
                    log("!! " + stopped)
            elif ok:
                idle_since = None
                for i, (v, want) in enumerate(queue):
                    k = want if want in free else (free[0] if want is None else None)
                    if k is None:
                        continue
                    queue.pop(i)
                    free.remove(k)
                    running[k] = (v, launch(v, k), now())
                    log(f">> {v} khe {k} (cong {vals})")
                    launched = True
                    break
        if not launched:
            sleep(POLL_S)
    return timeline, stopped


def _launch_proc(mode, logdir):
    def launch(v, k):
        t, s = v.split("-s")
        lf = open(os.path.join(logdir, f"{v}@s{k}.log"), "w", encoding="utf-8")
        env = dict(os.environ, PYTHONUTF8="1")
        return subprocess.Popen([sys.executable, os.path.join(ROOT, "scripts", "p4_run.py"), "lib", f"{t}:{s}",
                                 "--slot", str(k), "--mode", mode], stdout=lf, stderr=subprocess.STDOUT, env=env,
                                cwd=ROOT)
    return launch


def merge(slots, control):
    """Chep dau ra khe ve exports/p4/<v> + dong variants.json (tru doi chung)."""
    vp = os.path.join(EXP, "variants.json")
    allres = json.load(open(vp, encoding="utf-8"))
    merged = []
    for k in slots:
        sp = os.path.join(EXP, "slots", f"s{k}", "variants.json")
        if not os.path.exists(sp):
            continue
        for r in json.load(open(sp, encoding="utf-8")):
            v = f"{r['template']}-s{r['seed']}"
            if v == control or r.get("status") != "ok":
                continue
            src, dst = os.path.join(ROOT, r["export_dir"]), os.path.join(EXP, v)
            if os.path.isdir(dst):
                shutil.rmtree(dst)
            shutil.copytree(src, dst)
            r = dict(r, slot_export_dir=r["export_dir"], export_dir=os.path.relpath(dst, ROOT).replace(os.sep, "/"))
            allres = [x for x in allres if (x["template"], x["seed"]) != (r["template"], r["seed"])] + [r]
            merged.append(v)
    ST.write_json_atomic(vp, sorted(allres, key=lambda x: (x["template"], x["seed"])))
    return merged


def main():
    argv = sys.argv[1:]
    sub = argv.pop(0) if argv and argv[0] == "merge" else "run"
    opt = lambda n, d: argv[argv.index(n) + 1] if n in argv else d  # noqa: E731
    slots = [int(x) for x in opt("--slots", "1").split(",")]
    mode = opt("--mode", "ceiling")
    control = opt("--control", None)
    vals = {opt("--slots", None), opt("--mode", None), control}
    pairs = [a for a in argv if not a.startswith("--") and a not in vals]
    ctl_v = control.replace(":", "-s") if control else None
    if sub == "merge":
        print(json.dumps({"merged": merge(slots, ctl_v)}))
        return 0
    os.makedirs(OUT, exist_ok=True)
    jobs = [(p.replace(":", "-s"), None) for p in pairs]
    if ctl_v:
        jobs.append((ctl_v, slots[-1]))          # doi chung: khe khac canary (khe 0), co dinh khe cuoi
    samples = []

    def gate():
        ok, why, v = gates(len(slots))
        samples.append({"t": time.time(), **v, "pagefile": pagefile_mb(), "ok": ok, "why": why})
        return ok, why, v

    t0 = time.time()
    tl, stopped = schedule(jobs, slots, _launch_proc(mode, OUT), lambda h: h.poll(), gate)
    res = {"slots": slots, "mode": mode, "jobs": [j[0] for j in jobs], "control": ctl_v, "timeline": tl,
           "stopped": stopped, "wall_s": round(time.time() - t0, 1), "gate_samples": samples}
    if ctl_v and any(x["variant"] == ctl_v and x["rc"] == 0 for x in tl):
        res["control_check"] = control_check(ctl_v, slots[-1])
    res["valid"] = (not stopped and all(x["rc"] == 0 for x in tl) and
                    (not ctl_v or (res.get("control_check") or {}).get("equal") is True))
    if res["valid"]:
        res["merged"] = merge(slots, ctl_v)
    ST.write_json_atomic(os.path.join(OUT, "batch.json"), res)
    print(json.dumps({k: res[k] for k in ("timeline", "stopped", "wall_s", "valid")}, default=str))
    if ctl_v and "control_check" in res:
        print(json.dumps(res["control_check"])[:2000])
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
