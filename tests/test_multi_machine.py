"""Chay nhieu may: chia viec, hang doi (fail-fast, chay tiep sau ngat, chot tai nguyen), dong goi nhanh ket qua,
gop (commit/hash cau hinh/trung/thieu), so sanh hieu chuan, danh sach image ghim."""
import json, os, subprocess, sys

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
import shard_jobs as SJ  # noqa: E402
import run_queue as RQ  # noqa: E402
import export_results as ER  # noqa: E402
import merge_results as MR  # noqa: E402
import compare_runs as CR  # noqa: E402
import vm_prereq as VP  # noqa: E402

C = "a" * 40
OKP = {"disk": lambda: 50.0, "ram": lambda: 8.0}


# ------------------------------------------------------------------ shard
def test_round1_assignment_whole_variants_per_machine():
    qs = SJ.shard(SJ.PLANS["round1"], ["lib", "gt"], C, "round1")
    got = {m: sorted({j["variant"] for j in q["jobs"]}) for m, q in qs.items()}
    assert got == {"may-nha": ["t01-s1", "t01-s2", "t03-s1", "t03-s2"], "azure": ["t04-s1", "t04-s2"],
                   "oracle": ["t02-s1", "t02-s2"]}
    for q in qs.values():                       # moi chinh sach cua bien the tren CUNG may
        by_v = {}
        for j in q["jobs"]:
            by_v.setdefault(j["variant"], []).append(j["policy"])
        assert all(sorted(p) == ["gt", "lib"] for p in by_v.values())
    assert qs["azure"]["jobs"][0]["argv"] == ["scripts/p4_run.py", "lib", "--mode", "ceiling", "t04:1"]


def test_shard_rejects_held_out_and_duplicates():
    with pytest.raises(ValueError, match="held-out"):
        SJ.validate({"a": [("t05", 1)]})
    with pytest.raises(ValueError, match="2 may"):
        SJ.validate({"a": [("t01", 1)], "b": [("t01", 1)]})


def test_shard_main_writes_yaml_and_plan(tmp_path):
    SJ.main(["x", "round1", "--commit", C, "--out", str(tmp_path)])
    q = yaml.safe_load(open(tmp_path / "azure.yaml", encoding="utf-8"))
    plan = json.load(open(tmp_path / "plan.json", encoding="utf-8"))
    assert q["machine"] == "azure" and q["commit"] == C and plan["assignment"]["t02-s2"] == "oracle"


# ------------------------------------------------------------------ queue
def _q(n=3):
    return {"round": "r1", "machine": "azure", "commit": C,
            "jobs": [{"id": f"t04-s{i}/lib", "variant": f"t04-s{i}", "policy": "lib", "argv": ["x"]}
                     for i in range(1, n + 1)]}


def test_queue_sequential_fail_fast_and_no_self_retry(tmp_path):
    sp, calls = str(tmp_path / "st.json"), []
    rc = RQ.run_queue(_q(), sp, runner=lambda j, lp: calls.append(j["id"]) or (1 if j["id"] == "t04-s2/lib" else 0),
                      probe=OKP, commit=C, machine="azure", log=lambda *a: None)
    assert rc == 1 and calls == ["t04-s1/lib", "t04-s2/lib"]
    st = json.load(open(sp, encoding="utf-8"))
    assert st["jobs"]["t04-s1/lib"]["status"] == "done" and st["jobs"]["t04-s2/lib"]["status"] == "failed"
    calls.clear()                               # chay lai: KHONG tu lap job loi
    assert RQ.run_queue(_q(), sp, runner=lambda j, lp: calls.append(j) or 0, probe=OKP, commit=C, machine="azure",
                        log=lambda *a: None) == 1 and calls == []
    assert RQ.run_queue(_q(), sp, runner=lambda j, lp: calls.append(j["id"]) or 0, probe=OKP, commit=C,
                        machine="azure", retry_failed=True, log=lambda *a: None) == 0
    assert calls == ["t04-s2/lib", "t04-s3/lib"]           # job done khong chay lai


def test_queue_resumes_interrupted_job(tmp_path):
    sp = str(tmp_path / "st.json")

    def boom(j, lp):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        RQ.run_queue(_q(2), sp, runner=boom, probe=OKP, commit=C, machine="azure", log=lambda *a: None)
    assert json.load(open(sp, encoding="utf-8"))["jobs"]["t04-s1/lib"]["status"] == "running"
    calls = []
    assert RQ.run_queue(_q(2), sp, runner=lambda j, lp: calls.append(j["id"]) or 0, probe=OKP, commit=C,
                        machine="azure", log=lambda *a: None) == 0
    st = json.load(open(sp, encoding="utf-8"))
    assert calls == ["t04-s1/lib", "t04-s2/lib"] and st["jobs"]["t04-s1/lib"]["attempts"] == 2
    assert any(e["event"] == "resume_after_interrupt" for e in st["events"])


@pytest.mark.parametrize("probe,why", [({"disk": lambda: 5.9, "ram": lambda: 8.0}, "dia"),
                                       ({"disk": lambda: 50.0, "ram": lambda: 1.0}, "RAM")])
def test_queue_stops_on_low_resources(tmp_path, probe, why):
    msgs, calls = [], []
    rc = RQ.run_queue(_q(1), str(tmp_path / "st.json"), runner=lambda j, lp: calls.append(1) or 0, probe=probe,
                      commit=C, machine="azure", log=msgs.append, sleep=lambda s: None)   # cho 10 phut (gia)
    assert rc == 3 and not calls and why in msgs[-1]


def test_queue_refuses_wrong_commit_or_machine(tmp_path):
    sp = str(tmp_path / "st.json")
    assert RQ.run_queue(_q(1), sp, runner=None, probe=OKP, commit="b" * 40, machine="azure", log=lambda *a: None) == 4
    assert RQ.run_queue(_q(1), sp, runner=None, probe=OKP, commit=C, machine="oracle", log=lambda *a: None) == 4


# ------------------------------------------------------------------ export / merge
def _variant_dir(root, v, commit=C, cfg="c" * 64, facts=(("domain_dns", "a.example.lab"),), cost=100, drops=0):
    d = os.path.join(root, v)
    os.makedirs(d, exist_ok=True)
    json.dump({"commit": commit, "library_config_sha256": cfg,
               "sniffer": {"counts": {"M": 10}, "kernel_drops": drops}, "rate_net": {"max_1s_sliding": 30}},
              open(os.path.join(d, "run_manifest.json"), "w"))
    json.dump([{"type": t, "value": x} for t, x in facts], open(os.path.join(d, "attacker_facts.json"), "w"))
    json.dump({"C_lib_actual": cost, "C_lib_cmax": 200, "wall_s": 100.0,
               "per_action": {"dir_small": {"actual": cost, "wall_total_s": 100.0}}},
              open(os.path.join(d, "lib_result.json"), "w"))
    return d


def _bundle(tmp_path, machine, variants, commit=C, cfg="c" * 64, rnd="round1"):
    exp = tmp_path / f"exp_{machine}"
    for v in variants:
        _variant_dir(str(exp), v, commit=commit, cfg=cfg)
    q = {"round": rnd, "machine": machine, "commit": commit,
         "jobs": [{"id": f"{v}/lib", "variant": v, "policy": "lib", "argv": []} for v in variants]}
    st = {"jobs": {f"{v}/lib": {"status": "done"} for v in variants}}
    dest = tmp_path / f"br_{machine}"
    ER.bundle(q, st, str(dest), exp=str(exp))
    return str(dest)


def test_export_bundle_refuses_partial(tmp_path):
    q = _q(2)
    with pytest.raises(ValueError, match="chua xong"):
        ER.bundle(q, {"jobs": {"t04-s1/lib": {"status": "done"}}}, str(tmp_path / "d"), exp=str(tmp_path))
    _variant_dir(str(tmp_path / "e"), "t04-s1")
    meta = ER.bundle(q, {"jobs": {"t04-s1/lib": {"status": "done"}}}, str(tmp_path / "d"), exp=str(tmp_path / "e"),
                     allow_partial=True)
    assert meta["partial"] and meta["variants"] == ["t04-s1"] and meta["library_config_sha256"] == ["c" * 64]


def test_export_commits_orphan_results_branch(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    g = lambda *a: subprocess.run(["git", *a], cwd=repo, capture_output=True, text=True, check=True).stdout  # noqa
    g("init", "-q")
    g("config", "user.email", "t@example.invalid")
    g("config", "user.name", "t")
    (repo / "code.py").write_text("x = 1\n")
    g("add", ".")
    g("commit", "-q", "-m", "init")
    br = ER.branch_name("azure", "20261210")

    def fill(wt):
        os.makedirs(os.path.join(wt, "results", "azure"))
        open(os.path.join(wt, "results", "azure", "meta.json"), "w").write("{}")

    sha = ER.commit_branch(str(repo), br, fill, "results(round1): azure 20261210")
    assert g("rev-parse", br).strip() == sha
    assert g("ls-tree", "-r", "--name-only", br).split() == ["results/azure/meta.json"]   # chi ket qua
    assert g("log", "-1", "--format=%B", br).strip() == "results(round1): azure 20261210"  # 1 dong
    assert g("rev-list", "--count", br).strip() == "1"                                    # nhanh mo coi
    assert not g("worktree", "list").count("results_wt_")


def test_merge_ok_and_detects_problems(tmp_path):
    plan = {"round": "round1", "commit": C, "assignment": {"t01-s1": "may-nha", "t04-s1": "azure", "t02-s1": "oracle"}}
    a, b = _bundle(tmp_path, "may-nha", ["t01-s1"]), _bundle(tmp_path, "azure", ["t04-s1"])
    c = _bundle(tmp_path, "oracle", ["t02-s1"])
    src = lambda *roots: [(r, m, d) for r in roots for m, d in MR.machines_in(r).items()]  # noqa: E731
    rep = MR.check(src(a, b, c), plan)
    assert rep["ok"] and rep["owner"] == {"t01-s1": "may-nha", "t02-s1": "oracle", "t04-s1": "azure"}
    MR.merge(rep, str(tmp_path / "out"))
    assert os.path.exists(tmp_path / "out" / "t04-s1" / "lib_result.json")
    # thieu + trung + sai may + commit/hash cau hinh khac
    rep = MR.check(src(a, b), plan)
    assert not rep["ok"] and rep["missing"] == ["t02-s1"]
    dup = _bundle(tmp_path, "oracle", ["t01-s1"])
    rep = MR.check(src(a, b, dup), plan)
    assert any(p.startswith("TRUNG: t01-s1") for p in rep["problems"])
    bad = _bundle(tmp_path, "oracle", ["t02-s1"], commit="b" * 40)
    assert any("commit" in p for p in MR.check(src(a, b, bad), plan)["problems"])
    cfg = _bundle(tmp_path, "oracle", ["t02-s1"], cfg="d" * 64)
    assert any("hash cau hinh" in p for p in MR.check(src(a, b, cfg), plan)["problems"])


# ------------------------------------------------------------------ compare
def test_compare_runs_facts_cost_speed_drops(tmp_path):
    r = str(tmp_path)
    ref = _variant_dir(os.path.join(r, "home"), "t01-s1")
    same = _variant_dir(os.path.join(r, "az"), "t01-s1", cost=101)
    diff = _variant_dir(os.path.join(r, "or"), "t01-s1", facts=(("domain_dns", "b.example.lab"),), cost=150, drops=3)
    rep = CR.compare([("may-nha", CR.load(ref)), ("azure", CR.load(same))])
    assert rep["ok"] and rep["rows"][1]["cost_rel_delta"] == 0.01
    rep = CR.compare([("may-nha", CR.load(ref)), ("oracle", CR.load(diff))])
    row = rep["rows"][1]
    assert not rep["ok"] and row["facts_extra"] == [("domain_dns", "b.example.lab")] and row["kernel_drops"] == 3
    assert "| oracle | False |" in CR.render(rep)


# ------------------------------------------------------------------ vm_prereq
def test_pinned_images_cover_catalog_tools_and_local_builds():
    imgs = VP.pinned_images()
    assert all("@sha256:" in i for i in imgs)
    names = {VP.repo_of(i) for i in imgs}
    assert {"bkimminich/juice-shop", "projectdiscovery/nuclei", "python", "jasonish/suricata", "zeek/zeek",
            "range/minio", "range/petclinic", "range/caddy-ratelimit"} <= names
    assert VP.repo_of("range/minio:RELEASE.2025-10-15T17-29-55Z@sha256:" + "0" * 64) == "range/minio"


def test_local_image_digest_mismatch_stops():
    ref = "range/minio:R@sha256:" + "1" * 64

    class R:
        def __init__(self, out, rc=0):
            self.stdout, self.returncode = out, rc

    assert VP.local_status(ref, run=lambda a: R("range/minio sha256:" + "1" * 64 + "\n")) == (True, "khop")
    ok, why = VP.local_status(ref, run=lambda a: R("range/minio sha256:" + "2" * 64 + "\n"))
    assert not ok and "!= ghim" in why
    assert VP.local_status(ref, run=lambda a: R("")) == (False, "thieu")


def test_round1_jobs_use_ceiling_mode():
    import shard_jobs as SJ
    for p in ("lib", "gt"):
        j = SJ.jobs_for("t02", 1, [p])[0]
        assert j["argv"] == ["scripts/p4_run.py", p, "--mode", "ceiling", "t02:1"]
    import p4_run as P                                   # p4_run tach dung cap bien the khi co --mode o giua
    argv = ["p4_run.py", "lib", "--mode", "ceiling", "t02:1"]
    vals = {P._opt(argv, "--slot", None), P._opt(argv, "--mode", None)}
    assert [a for a in argv[2:] if not a.startswith("--") and a not in vals] == ["t02:1"]


def test_shard_commit_ref_resolved_to_full_sha(tmp_path):
    import subprocess
    import shard_jobs as SJ
    head = subprocess.run(["git", "-C", SJ.ROOT, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    assert SJ.resolve_commit("HEAD") == head and len(head) == 40
    assert SJ.resolve_commit(head[:10]) == head
    out = tmp_path / "q"
    assert SJ.main(["shard_jobs.py", "round1", "--commit", "HEAD", "--out", str(out)]) == 0
    import yaml
    q = yaml.safe_load(open(out / "oracle.yaml", encoding="utf-8"))
    assert q["commit"] == head                                  # khong bao gio ghi chuoi "HEAD"
    with pytest.raises(SystemExit):
        SJ.resolve_commit("khong-ton-tai-ref")


def test_machine_profile_script_writes_profile(tmp_path, monkeypatch):
    import machine_profile as MP
    import vm_prereq as VP
    monkeypatch.setenv("RECON_MACHINE_ID", "may-nha")
    monkeypatch.setattr(VP, "pinned_images", lambda paths=None: [])
    monkeypatch.setattr(VP, "docker_info", lambda run=None: {"ServerVersion": "x"})
    out = tmp_path / "machine_profile.json"
    rc = MP.main(["machine_profile.py", "--pytest", "0", "--out", str(out)])
    p = json.load(open(out, encoding="utf-8"))
    assert rc == 0 and p["machine_id"] == "may-nha" and p["pytest_rc"] == 0 and p["ready"] is True
    assert p["library_config_sha256"] and "free_guard_gb" in p
    src = open(os.path.join(ROOT, "scripts", "bootstrap_vm.sh"), encoding="utf-8").read()
    assert "python scripts/machine_profile.py" in src                # bootstrap dung CUNG script


def test_export_packages_machine_profile(tmp_path):
    src = open(os.path.join(ROOT, "scripts", "export_results.py"), encoding="utf-8").read()
    assert 'profile=os.path.join(ROOT, "exports", "machine_profile.json")' in src


def test_withdraw_pending_job_is_skipped_safely(tmp_path):
    q = {"round": "r", "machine": "azure", "commit": "c" * 40,
         "jobs": [{"id": "t04-s1/lib", "argv": ["x"]}, {"id": "t04-s2/lib", "argv": ["y"]}]}
    sp = str(tmp_path / "r" / "azure.state.json")
    ran = []

    def runner(job, log_path):
        ran.append(job["id"])
        if job["id"] == "t04-s1/lib":                      # trong luc job 1 chay, may khac nhan job 2
            RQ.withdraw(sp, "t04-s2/lib", "oracle")
        return 0
    rc = RQ.run_queue(q, sp, runner=runner, probe={"disk": lambda: 100, "ram": lambda: 100}, commit="c" * 40,
                      machine="azure", log=lambda *a: None)
    st = json.load(open(sp, encoding="utf-8"))
    assert rc == 0 and ran == ["t04-s1/lib"] and st["jobs"]["t04-s2/lib"]["status"] == "withdrawn"
    with pytest.raises(ValueError):                         # job da xong/dang chay: khong rut duoc
        RQ.withdraw(sp, "t04-s1/lib", "oracle")


def test_export_uses_rerun_dir_for_archived_variant(tmp_path):
    exp = tmp_path / "p4"
    (exp / "archive" / "t04-s1_R40_pre-kernel-ts").mkdir(parents=True)
    (exp / "archive" / "t04-s1_R40_pre-kernel-ts" / "ARCHIVE.md").write_text("x")
    (exp / "t04-s1").mkdir()                                              # du lieu VONG 0 (git theo doi)
    (exp / "reruns" / "t04-s1_20261201T000000").mkdir(parents=True)       # rerun cu (truoc job)
    (exp / "reruns" / "t04-s1_20261210T231523").mkdir(parents=True)       # run cua job nay
    (exp / "t04-s2").mkdir()
    assert ER.variant_source(str(exp), "t04-s1", "2026-12-10T23:15:21") == str(exp / "reruns" / "t04-s1_20261210T231523")
    assert ER.variant_source(str(exp), "t04-s2", "2026-12-11T01:00:00") == str(exp / "t04-s2")
    with pytest.raises(ValueError):
        ER.variant_source(str(exp), "t04-s1", "2026-12-11T05:00:00")      # khong co rerun sau khi job bat dau


def test_ram_gate_waits_then_passes_or_stops(tmp_path):
    q = {"round": "r", "machine": "may-nha", "commit": "c" * 40, "jobs": [{"id": "t03-s2/lib", "argv": ["x"]}]}
    ram = iter([2.6, 2.7, 3.97])                               # RAM giai phong dan sau khi lab truoc ha
    slept, ran = [], []
    rc = RQ.run_queue(q, str(tmp_path / "r" / "may-nha.state.json"), runner=lambda j, lp: ran.append(j["id"]) or 0,
                      probe={"disk": lambda: 100, "ram": lambda: next(ram)}, commit="c" * 40, machine="may-nha",
                      log=lambda *a: None, sleep=slept.append)
    assert rc == 0 and ran == ["t03-s2/lib"] and slept == [RQ.GATE_POLL_S] * 2
    st = json.load(open(tmp_path / "r" / "may-nha.state.json", encoding="utf-8"))
    assert st["events"][0]["event"] == "gate_wait" and st["events"][0]["passed"] is True
    slept2 = []
    rc = RQ.run_queue(dict(q, jobs=[{"id": "t03-s3/lib", "argv": ["x"]}]), str(tmp_path / "r2" / "may-nha.state.json"),
                      runner=lambda j, lp: 0, probe={"disk": lambda: 100, "ram": lambda: 2.0}, commit="c" * 40,
                      machine="may-nha", log=lambda *a: None, sleep=slept2.append)
    assert rc == 3 and sum(slept2) == RQ.GATE_WAIT_S == 600 and RQ.GATE_POLL_S == 30   # het 10 phut -> dung ma 3


def test_export_keeps_failed_run_separately(tmp_path):
    exp = tmp_path / "p4"
    for v in ("t02-s1", "t02-s2"):
        (exp / v).mkdir(parents=True)
        (exp / v / "lib_result.json").write_text("{}")
    (exp / "variants.json").write_text(json.dumps([{"template": "t02", "seed": 1, "status": "ok"},   # dong cu vong 0
                                                   {"template": "t02", "seed": 2, "status": "ok"}]))
    q = {"round": "round1", "machine": "oracle", "commit": C,
         "jobs": [{"id": "t02-s1/lib", "variant": "t02-s1"}, {"id": "t02-s2/lib", "variant": "t02-s2"}]}
    st = {"jobs": {"t02-s1/lib": {"status": "failed", "rc": 1}, "t02-s2/lib": {"status": "done"}}}
    qd = tmp_path / "q"
    (qd / "logs").mkdir(parents=True)
    (qd / "logs" / "t02-s1__lib.log").write_text('# x\n{"status": "invalid_rate", "lib": {}}\n!! FAIL-FAST\n')
    meta = ER.bundle(q, st, str(tmp_path / "out"), exp=str(exp), allow_partial=True, include_failed=True, qdir=str(qd))
    base = tmp_path / "out" / "results" / "oracle"
    assert meta["variants"] == ["t02-s2"] and meta["invalid"] == {"t02-s1": {"job": "t02-s1/lib", "label": "invalid_rate",
                                                                          "rc": 1}}
    assert (base / "variants" / "t02-s2").is_dir() and not (base / "variants" / "t02-s1").exists()
    assert json.load(open(base / "invalid" / "t02-s1" / "INVALID.json"))["label"] == "invalid_rate"


def test_job_env_sets_machine_id_from_queue(monkeypatch):
    monkeypatch.delenv("RECON_MACHINE_ID", raising=False)
    env = RQ.job_env("azure", base={"PATH": "x"})
    assert env == {"PATH": "x", "RECON_MACHINE_ID": "azure"}
    monkeypatch.setenv("RECON_MACHINE_ID", "recon-azure")             # phien chay dat sai -> hang doi thang
    assert RQ.job_env("azure")["RECON_MACHINE_ID"] == "azure"
