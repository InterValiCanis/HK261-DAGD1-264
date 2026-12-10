"""Lo do tran P4: tuan tu, khe 0, --mode ceiling, R = L.RATE_LIMIT, FAIL-FAST.

    python scripts/p4_ceiling_batch.py t04:2 t02:1 t02:2 t03:1 t03:2 t01:1 t01:2

Moi bien the: (cho RAM trong Windows >= 400 MB, khong bo) -> p4_run lib --mode ceiling --slot 0 -> p4_diag ->
p4_ceiling_check. DUNG ca lo khi: status != ok (gom restart/OOM, chi phi > c_max, toc do vuot nguong: worker R+1,
Nuclei 2R+1 - p4_run.lib_verdict) hoac cong thuc tran khong dat het. Dat -> rate_verified = true trong variants.json.
Sau moi run in: bien the | tran macro | max toc do worker | max toc do Nuclei | restart | wall-clock.
"""
import ctypes, json, os, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts")]
from reconf.lib import storage as ST  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")
MIN_WIN_FREE_MB = 400
PY = sys.executable


def win_free_mb():
    class MS(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong), ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    m = MS()
    m.dwLength = ctypes.sizeof(MS)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return m.ullAvailPhys // (1024 * 1024)


def wait_ram(free=win_free_mb, sleep=time.sleep, poll=30, log=print):
    """Cho (khong bo) toi khi RAM trong Windows >= MIN_WIN_FREE_MB. Tra so giay da cho."""
    waited, f = 0, free()
    while f < MIN_WIN_FREE_MB:
        if waited == 0:
            log(f"   RAM trong Windows {f} MB < {MIN_WIN_FREE_MB} MB -> cho", flush=True)
        sleep(poll)
        waited += poll
        f = free()
    return waited


def row_of(v):
    t, s = v.split("-s")
    for r in json.load(open(os.path.join(EXP, "variants.json"), encoding="utf-8")):
        if r["template"] == t and r["seed"] == int(s):
            return r
    return None


def summary_line(v, row, cc):
    lb = row.get("library") or {}
    ro = lb.get("rate_observed") or {}
    wall = round((row.get("startup_s") or 0) + 30 + (lb.get("wall_s") or 0) + (row.get("teardown_s") or 0))
    return (f"{v} | tran macro {lb['recall_main']['macro']} (relaxed {lb['recall_relaxed']['macro']}) | "
            f"worker max {ro.get('worker_net_max_1s')}/s (<= {ro.get('threshold_worker')}) | "
            f"Nuclei max {ro.get('nuclei_net_max_1s')}/s (<= {ro.get('threshold_nuclei')}) | "
            f"restart {sum((row.get('restarts') or {}).values())} | wall {wall} s (thu vien {lb.get('wall_s')} s) | "
            f"tran {sum(c['ok'] for c in cc['checks'])}/{len(cc['checks'])}")


def run_one(tid, seed):
    v = f"{tid}-s{seed}"
    rc = subprocess.run([PY, os.path.join(ROOT, "scripts", "p4_run.py"), "lib", f"{tid}:{seed}", "--mode", "ceiling",
                         "--slot", "0"], cwd=ROOT).returncode
    row = row_of(v)
    if rc != 0 or not row or row.get("status") != "ok" or row.get("mode") != "ceiling":
        return False, f"!! FAIL-FAST {v}: p4_run rc={rc} status={(row or {}).get('status')}", None
    subprocess.run([PY, os.path.join(ROOT, "scripts", "p4_diag.py"), "--tag", f"ceiling_{v}", "--only", v],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    rc2 = subprocess.run([PY, os.path.join(ROOT, "scripts", "p4_ceiling_check.py"), v, "--diag",
                          os.path.join(EXP, "diag", f"diag_ceiling_{v}.json")], cwd=ROOT,
                         capture_output=True, text=True).returncode
    cc = json.load(open(os.path.join(EXP, "diag", f"ceiling_check_{v}.json"), encoding="utf-8"))
    n_ok, n = sum(c["ok"] for c in cc["checks"]), len(cc["checks"])
    vp = os.path.join(EXP, "variants.json")
    allr = json.load(open(vp, encoding="utf-8"))
    for r in allr:
        if (r["template"], r["seed"]) == (tid, seed):
            r["ceiling_check"] = {"ok": cc["ok"], "passed": n_ok, "total": n}
            r["rate_verified"] = bool(cc["ok"] and rc2 == 0)
            row = r
    ST.write_json_atomic(vp, allr)
    line = summary_line(v, row, cc)
    if rc2 != 0 or not cc["ok"]:
        bad = [c["check"] for c in cc["checks"] if not c["ok"]]
        return False, line + f"\n!! FAIL-FAST {v}: cong thuc tran {n_ok}/{n}: {bad}", row
    return True, line, row


def main(args):
    pairs = [(a.split(":")[0], int(a.split(":")[1])) for a in args]
    print(f"== lo do tran: {', '.join(f'{t}-s{s}' for t, s in pairs)}", flush=True)
    for tid, seed in pairs:
        wait_ram()
        t0 = time.time()
        print(f"-- {tid}-s{seed} bat dau {time.strftime('%H:%M:%S')} (RAM trong {win_free_mb()} MB)", flush=True)
        ok, line, _ = run_one(tid, seed)
        print("## " + line + f" | tong {round(time.time() - t0)} s", flush=True)
        if not ok:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
