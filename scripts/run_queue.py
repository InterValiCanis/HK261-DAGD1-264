"""Chay hang doi job YAML (tu scripts/shard_jobs.py) TUAN TU tren may nay: fail-fast, chay tiep duoc sau khi ngat,
chan khi RAM/dia thap.

    python scripts/run_queue.py queues/round1/azure.yaml [--retry-failed] [--machine azure] [--dry-run]

Trang thai: exports/queue/<round>/<may>.state.json (ghi nguyen tu sau MOI buoc). Job:
  done     -> bo qua khi chay lai;
  running  -> bi ngat giua chung (Ctrl-C, mat dien) -> chay LAI tu dau (p4_run tu don lab cu khi khoi dong);
  failed   -> DUNG, khong tu lap; chay lai chi khi --retry-failed (sau khi da sua offline).
Chot truoc MOI job: commit HEAD == commit cua hang doi; ten may khop; dia trong (hostenv) >= MIN_DISK_GB;
RAM kha dung >= MIN_RAM_GB. Tai nguyen khong dat -> CHO toi da GATE_WAIT_S (kiem moi GATE_POLL_S) roi DUNG ma 3;
sai commit/may -> DUNG ma 4 ngay.
Ma thoat: 0 xong het; 1 job loi (fail-fast); 3 tai nguyen thap; 4 sai commit/may.
"""
import json, os, subprocess, sys, time

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.lib import hostenv as HE, storage as ST  # noqa: E402

MIN_DISK_GB = 6
MIN_RAM_GB = 3.0
GATE_WAIT_S = 600       # chot tai nguyen: CHO toi da 10 phut (RAM/dia vua giai phong sau khi lab truoc ha) roi moi dung ma 3
GATE_POLL_S = 30
QDIR = os.path.join(ROOT, "exports", "queue")


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def load_queue(path):
    with open(path, encoding="utf-8") as fh:
        q = yaml.safe_load(fh)
    ids = [j["id"] for j in q["jobs"]]
    if len(ids) != len(set(ids)):
        raise ValueError("id job trung trong hang doi")
    return q


def withdrawn_path(spath):
    """Danh sach job DA RUT khoi hang doi may nay (can tai: may khac nhan) - doc lai TRUOC MOI job."""
    return spath.replace(".state.json", ".withdrawn.json")


def load_withdrawn(spath):
    p = withdrawn_path(spath)
    if not os.path.exists(p):
        return set()
    return set(json.load(open(p, encoding="utf-8")).get("jobs") or [])


def withdraw(spath, job_id, to_machine, st=None):
    """Rut job CHUA BAT DAU (pending) khoi hang doi -> ghi file withdrawn (nguyen tu). Job dang chay/da xong -> tu choi."""
    cur = json.load(open(spath, encoding="utf-8")) if os.path.exists(spath) else {"jobs": {}}
    status = (cur.get("jobs", {}).get(job_id) or {}).get("status", "pending")
    if status != "pending":
        raise ValueError(f"{job_id} dang o trang thai {status}: khong rut duoc an toan")
    p = withdrawn_path(spath)
    doc = json.load(open(p, encoding="utf-8")) if os.path.exists(p) else {"jobs": [], "log": []}
    if job_id not in doc["jobs"]:
        doc["jobs"].append(job_id)
        doc["log"].append({"t": now(), "job": job_id, "to": to_machine})
    ST.write_json_atomic(p, doc)
    return doc


def state_path(q, qdir=QDIR):
    return os.path.join(qdir, q["round"], f"{q['machine']}.state.json")


def load_state(path, q):
    if os.path.exists(path):
        st = json.load(open(path, encoding="utf-8"))
        if st.get("commit") != q["commit"]:
            raise SystemExit(f"trang thai cu thuoc commit {st.get('commit')} != hang doi {q['commit']}")
        return st
    return {"round": q["round"], "machine": q["machine"], "commit": q["commit"], "jobs": {}, "events": []}


def head():
    return subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def gates(probe=None):
    """-> (ma, ly do) ; ma 0 = qua."""
    p = probe or {"disk": HE.free_guard_gb, "ram": HE.free_ram_gb}
    d, r = p["disk"](), p["ram"]()
    if d is not None and d < MIN_DISK_GB:
        return 3, f"DUNG: dia trong {d} GB < {MIN_DISK_GB}"
    if r is not None and r < MIN_RAM_GB:
        return 3, f"DUNG: RAM kha dung {r} GB < {MIN_RAM_GB}"
    return 0, ""


def wait_gates(probe=None, sleep=time.sleep, max_wait=GATE_WAIT_S, poll=GATE_POLL_S, on_wait=None):
    """Kiem chot tai nguyen; khong dat -> cho tung `poll` giay, toi da `max_wait` giay. -> (ma, ly do, giay da cho).
    Van hanh, KHONG doi tieu chi run: het thoi gian van dung ma 3 nhu truoc."""
    waited = 0
    while True:
        code, why = gates(probe)
        if not code or waited >= max_wait:
            return code, why, waited
        if on_wait:
            on_wait(why, waited)
        sleep(poll)
        waited += poll


def job_env(machine, base=None):
    """Moi truong cho job con: RECON_MACHINE_ID = may CUA HANG DOI (neo AuditLog anchors/<may>.jsonl, exports/machine/
    <may>) - khong phu thuoc bien moi truong cua phien chay (tmux quen dat -> neo ghi vao anchors/<hostname>.jsonl)."""
    env = dict(os.environ if base is None else base)
    env["RECON_MACHINE_ID"] = machine
    return env


def run_job(job, log_path, machine=None):
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(f"# {now()} {' '.join(job['argv'])}\n")
        fh.flush()
        return subprocess.run([sys.executable, *job["argv"]], cwd=ROOT, stdout=fh, stderr=subprocess.STDOUT,
                              env=job_env(machine or HE.machine_id())).returncode


def run_queue(q, spath, runner=run_job, probe=None, commit=None, machine=None, retry_failed=False, log=print,
              sleep=time.sleep):
    if (commit or head()) != q["commit"]:
        log(f"DUNG: HEAD {commit or head()} != commit hang doi {q['commit']}")
        return 4
    if (machine or HE.machine_id()) != q["machine"]:
        log(f"DUNG: may nay '{machine or HE.machine_id()}' != may cua hang doi '{q['machine']}' (RECON_MACHINE_ID)")
        return 4
    os.makedirs(os.path.dirname(spath), exist_ok=True)
    st = load_state(spath, q)
    save = lambda: ST.write_json_atomic(spath, st)  # noqa: E731
    for job in q["jobs"]:
        js = st["jobs"].setdefault(job["id"], {"status": "pending", "attempts": 0})
        if js["status"] in ("done", "withdrawn"):
            continue
        if js["status"] == "pending" and job["id"] in load_withdrawn(spath):     # can tai: may khac da nhan
            js.update(status="withdrawn", ended=now())
            st["events"].append({"t": now(), "job": job["id"], "event": "withdrawn"})
            save()
            log(f"-- {job['id']}: da rut khoi hang doi (may khac nhan)")
            continue
        if js["status"] == "failed" and not retry_failed:
            log(f"DUNG: {job['id']} da loi truoc do (rc={js.get('rc')}); sua offline roi --retry-failed")
            return 1
        if js["status"] == "running":
            st["events"].append({"t": now(), "job": job["id"], "event": "resume_after_interrupt"})
        code, why, waited = wait_gates(probe, sleep, on_wait=lambda w, t: log(f"cho tai nguyen ({t} s): {w}"))
        if waited:
            st["events"].append({"t": now(), "job": job["id"], "event": "gate_wait", "waited_s": waited,
                                 "passed": not code, "why": why})
            save()
        if code:
            st["events"].append({"t": now(), "job": job["id"], "event": "gate", "why": why})
            save()
            log(why)
            return code
        js.update(status="running", started=now(), attempts=js["attempts"] + 1)
        save()
        log(f"== {job['id']} (lan {js['attempts']})")
        t0 = time.monotonic()
        lp = os.path.join(os.path.dirname(spath), "logs", job["id"].replace("/", "__") + ".log")
        rc = runner(job, lp, q["machine"]) if runner is run_job else runner(job, lp)
        js.update(rc=rc, ended=now(), wall_s=round(time.monotonic() - t0, 1), status="done" if rc == 0 else "failed")
        save()
        if rc != 0:
            log(f"!! FAIL-FAST: {job['id']} rc={rc} -> dung hang doi")
            return 1
    log("hang doi xong")
    return 0


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    q = load_queue(argv[1])
    opt = lambda n: argv[argv.index(n) + 1] if n in argv else None  # noqa: E731
    if "--dry-run" in argv:
        print(json.dumps({"machine": q["machine"], "commit": q["commit"], "jobs": [j["id"] for j in q["jobs"]],
                          "gates": gates()}, ensure_ascii=False))
        return 0
    return run_queue(q, state_path(q), machine=opt("--machine"), retry_failed="--retry-failed" in argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
