"""Hieu chuan MOT may (chay tren moi may, cung commit): kiem GT on dinh + mot run do tran, xuat goi calib.

    python scripts/calibrate.py [--slot 1] [--gap 180] [--push] [--replace]

Buoc (fail-fast; khong tu chay lai):
  1. GT t01-s1 HAI lan (moi lan dung/ha lab rieng, cach --gap giay, khe --slot, ceiling) -> hai gt.json phai GIONG HET
     (facts + counts + waf_protected; route da chuan hoa {date}; bo khoi 'oracle' co thoi diem).
  2. Do tran t01-s1 --mode ceiling MOT lan (thu vien day du, cung khe) - chi khi buoc 1 dat.
  3. Goi exports/calib/<machine_id>/: gt_run1.json, gt_run2.json, gt_audit_run{1,2}.jsonl, lib_result.json,
     attacker_facts.json, run_manifest.json, machine_profile.json, calib.json (tom tat) -> nhanh mo coi
     results/<machine_id>-calib (commit 1 dong; --push de day; --replace ghi de nhanh cu cua chinh may nay).
Du lieu vong 0 (exports/p4/<v>, build/<v>) KHONG bi dung: moi output o exports/p4/calib_work/ va build/<v>@s<k>.
So 3 may: python scripts/compare_runs.py --calib results/may-nha-calib results/azure-calib results/oracle-calib
"""
import json, os, shutil, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from reconf.lib import hostenv as HE, storage as ST  # noqa: E402

TID, SEED = "t01", 1
WORK = os.path.join(ROOT, "exports", "p4", "calib_work")
PKG = os.path.join(ROOT, "exports", "calib")


def branch(mid):
    return f"results/{mid}-calib"


def _audit_kinds(path, kind):
    if not os.path.exists(path):
        return []
    return [json.loads(ln) for ln in open(path, encoding="utf-8") if f'"{kind}"' in ln]


DETAIL_MAX = 4000


def run_detail(r):
    """Chi tiet loi cua mot run p4_run.one (traceback day du neu co), <= DETAIL_MAX ky tu (giu PHAN CUOI)."""
    return (r.get("traceback") or r.get("error") or "")[-DETAIL_MAX:]


def status_line(ok, cmp):
    """Dong in ra stdout sau buoc GT (kem 'detail' = traceback khi loi)."""
    return json.dumps({"gt_stable": ok, **{k: cmp.get(k) for k in ("identical", "dated_log", "counts", "error",
                                                                    "detail") if k in cmp}}, ensure_ascii=False)


def gt_twice(P, gap, sleep=time.sleep):
    """-> (ok, so sanh, [res run1, res run2]). Dung CHINH p4_run.one (GT-only) + p4_gt_stability.compare."""
    import p4_gt_stability as GS
    runs = []
    for i in (1, 2):
        P.EXP = os.path.join(WORK, f"gt_run{i}")
        HE.safe_rmtree(P.EXP)
        os.makedirs(P.EXP)
        r = P.one(TID, SEED, lib=False, mode="ceiling")
        runs.append(r)
        if r.get("status") != "ok":
            return False, {"error": f"gt run{i}: {r.get('status')}", "detail": run_detail(r)}, runs
        if i == 1:
            sleep(gap)
    g = [json.load(open(os.path.join(ROOT, r["export_dir"], "gt.json"), encoding="utf-8")) for r in runs]
    cmp = GS.compare(*g)
    return cmp["identical"] and all(cmp["dated_log"]), cmp, runs


def ceiling(P):
    P.EXP = os.path.join(WORK, "ceiling")
    HE.safe_rmtree(P.EXP)
    os.makedirs(P.EXP)
    return P.one(TID, SEED, lib=True, mode="ceiling")


def copy_machine_private(mid, d, root=ROOT):
    """Du lieu rieng cua may vao goi ket qua: neo AuditLog (anchors/<mid>.jsonl -> anchors.jsonl) + canary_check."""
    a = HE.anchor_path(mid, root)
    if os.path.exists(a):
        shutil.copy(a, os.path.join(d, "anchors.jsonl"))
    for ext in (".json", ".md"):
        c = os.path.join(HE.machine_dir(mid, root), "canary_check" + ext)
        if os.path.exists(c):
            shutil.copy(c, os.path.join(d, "canary_check" + ext))


def package(mid, runs, cr, cmp, slot, gap, commit, dest=PKG):
    d = os.path.join(dest, mid)
    HE.safe_rmtree(d)
    os.makedirs(d)
    missing = []
    for i, r in enumerate(runs, 1):                   # run loi co the thieu file -> bo qua, ghi lai, van dong goi
        e = os.path.join(ROOT, r["export_dir"]) if r.get("export_dir") else None
        for src, dst in (("gt.json", f"gt_run{i}.json"), ("gt_audit.jsonl", f"gt_audit_run{i}.jsonl")):
            if e and os.path.exists(os.path.join(e, src)):
                shutil.copy(os.path.join(e, src), os.path.join(d, dst))
            else:
                missing.append(dst)
    ce = os.path.join(ROOT, cr["export_dir"]) if cr else None
    for f in ("lib_result.json", "attacker_facts.json", "run_manifest.json"):
        if ce and os.path.exists(os.path.join(ce, f)):
            shutil.copy(os.path.join(ce, f), os.path.join(d, f))
    prof = os.path.join(ROOT, "exports", "machine_profile.json")
    if os.path.exists(prof):
        shutil.copy(prof, os.path.join(d, "machine_profile.json"))
    copy_machine_private(mid, d)
    lib = (cr or {}).get("library") or {}
    man = json.load(open(os.path.join(d, "run_manifest.json"), encoding="utf-8")) \
        if os.path.exists(os.path.join(d, "run_manifest.json")) else {}
    summary = {
        "machine_id": mid, "commit": commit, "slot": slot, "gap_s": gap, "variant": f"{TID}-s{SEED}",
        "gt_stable": bool(cmp.get("identical")) and all(cmp.get("dated_log") or [False]),
        "gt_compare": {k: cmp.get(k) for k in ("identical", "counts", "dated_log", "only_run1", "only_run2", "error",
                                               "detail")},
        "runs": [{"status": r.get("status"), "error": (r.get("error") or "")[-500:] or None} for r in runs],
        "missing_files": missing,
        "oracle_listing_source": [[{k: x.get(k) for k in ("url", "front_length", "front_declared", "entries_front",
                                                          "entries_backend", "source")}
                                   for x in _audit_kinds(os.path.join(d, f"gt_audit_run{i}.jsonl"), "listing_source")]
                                  for i in (1, 2)],
        "warmup": [r.get("warmup", {}).get("ready") for r in runs],
        "ceiling": None if not cr else {
            "status": cr.get("status"), "C_lib_actual": lib.get("C_lib_actual"), "wall_s": lib.get("wall_s"),
            "library_config_sha256": lib.get("library_config_sha256"), "rate_check": man.get("rate_check"),
            "kernel_drops": (man.get("sniffer") or {}).get("kernel_drops"),
            "listing_truncated": (lib.get("listing_truncated") or {}).get("n")},
    }
    ST.write_json_atomic(os.path.join(d, "calib.json"), summary)
    return d, summary


def main(argv):
    opt = lambda n, dflt: argv[argv.index(n) + 1] if n in argv else dflt  # noqa: E731
    slot, gap = int(opt("--slot", "1")), int(opt("--gap", "180"))
    mid = HE.machine_id()
    commit = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no"], capture_output=True,
                      text=True).stdout.strip():
        raise SystemExit("DUNG: cay git co thay doi chua commit (calib phai dung dung commit)")
    if HE.free_guard_gb() < 6:
        raise SystemExit(f"DUNG: dia trong {HE.free_guard_gb()} GB < 6")
    import p4_run as P
    P.configure_slot(slot)
    t0 = time.time()
    ok, cmp, runs = gt_twice(P, gap)
    print(status_line(ok, cmp), flush=True)
    if cmp.get("detail"):
        print("detail (traceback):\n" + cmp["detail"], flush=True)
    cr = ceiling(P) if ok else None
    if cr:
        print(json.dumps({"ceiling": cr.get("status")}), flush=True)
    d, summary = package(mid, runs, cr, cmp, slot, gap, commit)       # ca run loi (file thieu -> missing_files)
    summary["wall_s"] = round(time.time() - t0, 1)
    ST.write_json_atomic(os.path.join(d, "calib.json"), summary)

    import export_results as ER
    br = branch(mid)
    if "--replace" in argv:
        subprocess.run(["git", "-C", ROOT, "branch", "-D", br], capture_output=True)

    def fill(wt):
        shutil.copytree(d, os.path.join(wt, "calib", mid))
    try:
        sha = ER.commit_branch(ROOT, br, fill, f"calib: {mid} {TID}-s{SEED} @ {commit[:12]}", push="--push" in argv,
                               force="--replace" in argv)
    except ER.GitError as ex:                    # in stderr cua git (vd thieu user.name/user.email), giu goi da tao
        print(f"DUNG: khong commit/push duoc nhanh {br}: {ex}\ngoi van o: {d}", flush=True)
        return 2
    print(json.dumps({"branch": br, "sha": sha, "package": os.path.relpath(d, ROOT).replace(os.sep, "/"),
                      "gt_stable": summary["gt_stable"], "ceiling": (summary["ceiling"] or {}).get("status")}))
    return 0 if ok and cr and cr.get("status") == "ok" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
