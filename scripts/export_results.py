"""Dong goi ket qua cua MAY NAY thanh nhanh git rieng results/<machine_id>-<YYYYMMDD> (nhanh mo coi, chi chua ket qua).

    python scripts/export_results.py queues/round1/azure.yaml [--push] [--date 20261210] [--allow-partial]
                                     [--include-failed]   # goi run hong vao results/<may>/invalid/<v> + INVALID.json
                                     [--replace]          # ghi de (force) nhanh ket qua cua chinh may nay

Noi dung nhanh (thu muc results/<may>/):
  meta.json            may, vong, commit, library_config_sha256 (phai giong nhau giua cac run), bien the, trang thai
  machine_profile.json exports/machine_profile.json (bootstrap_vm.sh)
  queue/               state.json + log tung job
  variants/<v>/        exports/p4/<v>/ (gt, facts, lib_result, run_manifest...) + dong variants.json cua bien the
Mac dinh chi dong goi khi MOI job cua hang doi la done (--allow-partial de dong goi do dang, meta ghi ro).
Commit MOT dong, khong dong ghi cong. Khong day (push) neu khong co --push.
"""
import json, os, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts")]
from reconf.lib import hostenv as HE, storage as ST  # noqa: E402
import run_queue as RQ  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")


def branch_name(machine, date):
    return f"results/{machine}-{date}"


def run_meta(edir):
    """(commit, library_config_sha256) ghi trong run_manifest cua bien the."""
    p = os.path.join(edir, "run_manifest.json")
    if not os.path.exists(p):
        return None, None
    m = json.load(open(p, encoding="utf-8"))
    return m.get("commit"), m.get("library_config_sha256")


def variant_source(exp, v, started=None):
    """Thu muc ket qua CUA RUN NAY: bien the co ban luu tru (exports/p4/archive/<v>_*) -> p4_run ghi vao
    exports/p4/reruns/<v>_<YYYYmmddTHHMMSS> (exports/p4/<v> la du lieu vong 0) -> lay ban rerun MOI NHAT bat dau tu
    luc job chay (started, gio may). Bien the thuong -> exports/p4/<v>."""
    import glob
    if not glob.glob(os.path.join(exp, "archive", f"{v}_*", "ARCHIVE.md")):
        return os.path.join(exp, v)
    runs = sorted(glob.glob(os.path.join(exp, "reruns", f"{v}_*")))
    if started:
        key = started.replace("-", "").replace(":", "")[:15]             # 2026-12-10T23:15:21 -> 20261210T231521
        runs = [r for r in runs if os.path.basename(r)[len(v) + 1:] >= key[:13]]
    if not runs:
        raise ValueError(f"{v}: bien the co ban luu tru nhung khong co exports/p4/reruns/{v}_* cua run nay")
    return runs[-1]


def job_status(qdir, job_id):
    """'status' trong dong JSON cuoi cua log job (queue/logs/<job>.log) - nguon dung cho nhan run hong; variants.json
    KHONG dung (run hong khong ghi dong moi, dong cu co the la 'ok' cua vong truoc)."""
    if not qdir:
        return None
    p = os.path.join(qdir, "logs", job_id.replace("/", "__") + ".log")
    if not os.path.exists(p):
        return None
    st = None
    for ln in open(p, encoding="utf-8", errors="replace"):
        ln = ln.strip()
        if ln.startswith("{") and '"status"' in ln:
            try:
                st = json.loads(ln).get("status") or st
            except ValueError:
                continue
    return st


def bundle(q, state, dest, exp=EXP, profile=None, qdir=None, allow_partial=False, include_failed=False):
    """Chep ket qua vao dest/results/<may>/ ; -> meta. Thieu job done ma khong allow_partial -> ValueError."""
    m = q["machine"]
    pending = [j["id"] for j in q["jobs"] if state["jobs"].get(j["id"], {}).get("status") not in ("done", "withdrawn")]   # withdrawn: may khac nhan
    if pending and not allow_partial:
        raise ValueError(f"chua xong: {pending} (--allow-partial de dong goi do dang)")
    base = os.path.join(dest, "results", m)
    os.makedirs(os.path.join(base, "variants"), exist_ok=True)
    rows = json.load(open(os.path.join(exp, "variants.json"), encoding="utf-8")) \
        if os.path.exists(os.path.join(exp, "variants.json")) else []
    variants = sorted({j["variant"] for j in q["jobs"] if state["jobs"].get(j["id"], {}).get("status") == "done"})
    runs = {}
    started = {j["variant"]: (state["jobs"].get(j["id"]) or {}).get("started") for j in q["jobs"]}
    for v in variants:
        src = variant_source(exp, v, started.get(v))
        if not os.path.isdir(src):
            raise ValueError(f"{v}: job done nhung khong co {src}")
        dst = os.path.join(base, "variants", v)
        shutil.copytree(src, dst, dirs_exist_ok=True)
        row = [r for r in rows if f"{r['template']}-s{r['seed']}" == v]
        ST.write_json_atomic(os.path.join(dst, "variant_row.json"), row[-1] if row else None)
        c, h = run_meta(src)
        runs[v] = {"commit": c, "library_config_sha256": h}
    invalid = {}
    if include_failed:                             # GIU goi run hong (vd invalid_rate) - thu muc RIENG, khong vao merge
        for j in q["jobs"]:
            if (state["jobs"].get(j["id"]) or {}).get("status") != "failed":
                continue
            v = j["variant"]
            src = variant_source(exp, v, started.get(v))
            if not os.path.isdir(src):
                continue
            dst = os.path.join(base, "invalid", v)
            shutil.copytree(src, dst, dirs_exist_ok=True)
            label = job_status(qdir, j["id"]) or "failed"     # status p4_run in ra cho CHINH job nay (vd invalid_rate)
            invalid[v] = {"job": j["id"], "label": label, "rc": (state["jobs"].get(j["id"]) or {}).get("rc")}
            ST.write_json_atomic(os.path.join(dst, "INVALID.json"), invalid[v])
    if qdir and os.path.isdir(qdir):
        shutil.copytree(qdir, os.path.join(base, "queue"), dirs_exist_ok=True)
    if profile and os.path.exists(profile):
        shutil.copy(profile, os.path.join(base, "machine_profile.json"))
    import calibrate as CA                          # neo AuditLog + canary_check cua may (khong nam trong file git)
    CA.copy_machine_private(m, base)
    meta = {"machine": m, "round": q["round"], "commit": q["commit"], "variants": variants, "runs": runs,
            "jobs": {j["id"]: state["jobs"].get(j["id"], {}).get("status", "pending") for j in q["jobs"]},
            "partial": bool(pending), "invalid": invalid, "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "library_config_sha256": sorted({r["library_config_sha256"] for r in runs.values()} - {None})}
    ST.write_json_atomic(os.path.join(base, "meta.json"), meta)
    return meta


class GitError(RuntimeError):
    pass


def git(args, cwd):
    """git ...; loi -> GitError kem stderr cua git (vd thieu user.name/user.email) thay vi chi ma thoat."""
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        raise GitError(f"git {' '.join(args)} (rc={r.returncode}): {(r.stderr or r.stdout).strip()[-2000:]}")
    return r.stdout.strip()


def commit_branch(repo, branch, fill, message, push=False, force=False):
    """Tao nhanh mo coi `branch` trong worktree tam, fill(thu_muc) chep noi dung, commit 1 dong; -> sha."""
    tmp = tempfile.mkdtemp(prefix="results_wt_")
    wt = os.path.join(tmp, "wt")
    git(["worktree", "add", "-q", "--no-checkout", "--detach", wt], repo)
    try:
        git(["checkout", "-q", "--orphan", branch], wt)
        git(["rm", "-rq", "--cached", "--ignore-unmatch", "."], wt)
        for x in os.listdir(wt):
            if x != ".git":
                p = os.path.join(wt, x)
                shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
        fill(wt)
        git(["add", "-A"], wt)
        git(["commit", "-q", "-m", message], wt)
        sha = git(["rev-parse", "HEAD"], wt)
        if push:
            git(["push", "-q", "origin", ("+" if force else "") + f"{branch}:{branch}"], wt)
        return sha
    finally:
        git(["worktree", "remove", "--force", wt], repo)
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    q = RQ.load_queue(argv[1])
    opt = lambda n, d=None: argv[argv.index(n) + 1] if n in argv else d  # noqa: E731
    sp = RQ.state_path(q)
    state = json.load(open(sp, encoding="utf-8")) if os.path.exists(sp) else {"jobs": {}}
    if q["machine"] != HE.machine_id():
        raise SystemExit(f"may nay '{HE.machine_id()}' != may cua hang doi '{q['machine']}'")
    date = opt("--date", time.strftime("%Y%m%d"))
    br = branch_name(q["machine"], date)
    meta = {}

    def fill(wt):
        meta.update(bundle(q, state, wt, profile=os.path.join(ROOT, "exports", "machine_profile.json"),
                           qdir=os.path.dirname(sp), allow_partial="--allow-partial" in argv,
                           include_failed="--include-failed" in argv))

    if "--replace" in argv:                        # ghi de nhanh ket qua CUA CHINH may nay (sua goi da day)
        subprocess.run(["git", "-C", ROOT, "branch", "-D", br], capture_output=True)
    sha = commit_branch(ROOT, br, fill, f"results({q['round']}): {q['machine']} {date} @ {q['commit'][:12]}",
                        push="--push" in argv, force="--replace" in argv)
    print(json.dumps({"branch": br, "sha": sha, "variants": meta.get("variants"), "partial": meta.get("partial")}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
