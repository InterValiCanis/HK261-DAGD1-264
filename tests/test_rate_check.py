"""Kiem toc do THUC (P4, sau t04-s1): nguong worker R+1 / Nuclei 2R+1 (ngoai le da khai bao), bucket worker 1 token,
sniffer dau thoi gian kernel, bieu do theo giay trong run_manifest, fail-fast khi vuot nguong."""
import json, os, shutil, subprocess, sys, time, uuid

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts")]
import attack_worker as W  # noqa: E402
import p4_run as P  # noqa: E402
from reconf.lib import library as L, ratecheck as RC, storage as ST  # noqa: E402
from reconf.lib.runner import PYIMG  # noqa: E402


class FakeClock:
    def __init__(self):
        self.t = 100.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


# ---------------------------------------------------------------- nguong
def test_thresholds_r_plus_1_for_every_action_round2():
    """Vong 2 (TASK 14): bo ngoai le 2R - Nuclei cung nguong R + 1 nhu moi action."""
    assert L.RATE_LIMIT == 40 and L.WORKER_BURST == 1
    for a in ("cd_generic", "dns_brute_large", "nuclei_tech", "nuclei_exposure_info"):
        assert L.rate_threshold(a) == 41
    assert set(L.NUCLEI_RATE_ACTIONS) == {"nuclei_tech", "nuclei_exposure_info"}
    assert L.rate_threshold("cd_generic", 20) == 21 and L.rate_threshold("nuclei_tech", 20) == 21


def test_thresholds_not_in_hashed_library_config():
    # nguong la phep KIEM, khong doi cach chay -> khong nam trong cau hinh da bam (doi nguong khong doi hash)
    cfg = json.dumps(L.library_config())
    assert "threshold" not in cfg and "NUCLEI_RATE" not in cfg and "burst" not in cfg.lower()


# ---------------------------------------------------------------- bucket worker: dung luong 1 token
def test_worker_bucket_capacity_is_one_token():
    c = FakeClock()
    m = W.Meter(10 ** 6, 40, clock=c.now, sleep=c.sleep)
    m.take()
    t1 = c.t
    m.take()                                   # token thu 2 phai cho du 1/R: khong co token du tru
    assert abs((c.t - t1) - 1 / 40) < 1e-9
    c.t += 60                                  # nghi lau: van chi 1 token (khong tich luy)
    t2 = c.t
    m.take()
    m.take()
    assert c.t - t2 == pytest.approx(1 / 40)
    assert m.rate_stats()["max_1s"] <= 41


# ---------------------------------------------------------------- tinh toc do tu su kien
def test_syn_retransmit_counted_once_and_sliding_window():
    ev = [f"S 10.10.0.5 80 {4000 + i} {100 + i / 40:.6f}" for i in range(80)]
    ev += [f"S 10.10.0.5 80 4000 {101.0:.6f}"]                     # SYN phat lai: khong phai ket noi moi
    assert RC.max_1s(ev) == 40                                     # khong dedup thi la 41
    assert RC.max_1s(["S 10.10.0.5 80 4000"]) is None               # dinh dang cu: khong dau thoi gian


def test_per_second_chart():
    ev = [f"H 10.10.0.5 80 {100 + i / 40:.6f}" for i in range(80)] + ["D 10.10.0.53 102.5"]
    ps = RC.per_second(ev)
    assert ps["t0"] == 100 and ps["units"] == [40, 40, 1]


def test_nuclei_rl19_bursts_pass_and_old_2r_shape_now_violates():
    """Vong 2: -rl 19 -> 2 cum (19 cuoi giay + 19 dau giay sau) = 38 <= 41; hinh dang -rl 40 (80) nay la vi pham."""
    burst19 = [f"H 10.10.0.5 80 {100.6 + i / 100:.6f}" for i in range(19)] + \
              [f"H 10.10.0.5 80 {101.0 + i / 100:.6f}" for i in range(19)]
    assert RC.max_1s(burst19) == 38
    log = [{"i": 0, "action": "nuclei_tech", "target": "u", "decision": "ok",
            "rate": {"limit": 40, "client_max_1s": None, "net_max_1s": 38}},
           {"i": 1, "action": "cd_generic", "target": "u", "decision": "ok",
            "rate": {"limit": 40, "client_max_1s": 40, "net_max_1s": 41}}]
    ro = P.rate_observed(log)
    assert ro["violations"] == [] and ro["nuclei_net_max_1s"] == 38 and ro["worker_net_max_1s"] == 41
    log[0]["rate"]["net_max_1s"] = 80
    ro = P.rate_observed(log)
    assert [(v["action"], v["threshold"]) for v in ro["violations"]] == [("nuclei_tech", 41)]


def test_lib_verdict_fail_fast_on_rate_and_cost():
    ok = {"per_action": {"a": {"violations": 0}}, "rate_observed": {"violations": []}}
    assert P.lib_verdict(ok) == "ok"
    assert P.lib_verdict(dict(ok, rate_observed={"violations": [{"i": 1}]})) == "invalid_rate"
    assert P.lib_verdict(dict(ok, per_action={"a": {"violations": 2}})) == "invalid_cost"


def test_invalid_rate_stops_batch(tmp_path):
    calls = []

    def runner(tid, seed, **kw):
        calls.append((tid, seed))
        return {"template": tid, "seed": seed, "status": "invalid_rate"}
    rc, done = P.run_batch([("t04", 2), ("t02", 1)], "lib", runner=runner, path=str(tmp_path / "variants.json"))
    assert rc == 1 and calls == [("t04", 2)]


# ---------------------------------------------------------------- run_manifest: bieu do theo giay, khong giu file
def test_finalize_keeps_per_second_chart_not_events(tmp_path):
    root = tmp_path / "run"
    (root / "attack").mkdir(parents=True)
    ev = ["# iface br-x", "# ts kernel"] + [f"S 10.10.0.5 80 {4000 + i} {100 + i / 40:.6f}" for i in range(80)]
    (root / "attack" / "bridge_events.log").write_text("\n".join(ev) + "\n")
    drive = os.path.splitdrive(str(root))[0] or ""
    ST.finalize_run(str(root), drive=drive, extra={"rate_check": {"limit": 40}})
    man = json.load(open(root / ST.MANIFEST))
    assert not (root / "attack" / "bridge_events.log").exists()
    assert man["rate_net"]["ts_source"] == "kernel"
    assert man["rate_net"]["per_second"]["units"] == [40, 40]
    assert man["rate_net"]["max_1s_sliding"] <= 41
    assert man["rate_check"] == {"limit": 40}


# ---------------------------------------------------------------- rerun bien the da luu tru: thu muc rieng
def test_archived_variant_detected(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "EXP", str(tmp_path))
    assert P.archived("t04-s1") is None
    d = tmp_path / "archive" / "t04-s1_R40_pre-kernel-ts"
    d.mkdir(parents=True)
    (d / "ARCHIVE.md").write_text("x")
    assert P.archived("t04-s1") == str(d)
    assert P.archived("t04-s2") is None


def test_rerun_row_goes_to_reruns_json_not_variants(tmp_path):
    vp = tmp_path / "variants.json"
    vp.write_text(json.dumps([{"template": "t04", "seed": 1, "status": "ok", "tag": "official"}]))

    def runner(tid, seed, **kw):
        return {"template": tid, "seed": seed, "status": "ok", "rerun_of_archive": "exports/p4/archive/x"}
    rc, _ = P.run_batch([("t04", 1)], "lib", runner=runner, path=str(vp))
    assert rc == 0
    assert json.load(open(vp))[0]["tag"] == "official"
    assert json.load(open(tmp_path / "reruns.json"))[0]["rerun_of_archive"] == "exports/p4/archive/x"


# ---------------------------------------------------------------- tich hop: worker R=40 + sniffer kernel ts
def _docker_ok():
    return bool(shutil.which("docker")) and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


NGINX = "nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"


@pytest.mark.docker
@pytest.mark.slow
@pytest.mark.serial
def test_sniffer_kernel_ts_worker_replay_r40_every_window_at_most_41(tmp_path):
    """Phat lai bang worker that o R = 40 (400 request) tren mang internal rieng; sniffer that (network host,
    SO_TIMESTAMPNS): moi cua so truot 1 s <= 41, nguon dau thoi gian = kernel.
    Dau thoi gian kernel = dong ho THUC: may ao Docker Desktop lui ~1.7 s moi ~28 s -> ratecheck hieu chinh theo mau
    '# clk' (cach 2) va dem SYN theo ISN (cong nguon dung lai khong bi gop). Xac nhan 11/12/2026: chay rieng 6 lan ->
    6/6 dat (400 SYN; mx hieu chinh 40-41; 3 lan co buoc nhay, mx tho 70/88/71). Bo cach ly.
    Giu log: dat RATE_EVLOG_DIR."""
    if not _docker_ok():
        pytest.skip("docker khong san sang")
    tag = uuid.uuid4().hex[:6]
    net, sub = f"ratets_{tag}", "10.98.5"
    names = [f"ratets_t_{tag}", f"ratets_a_{tag}", f"ratets_s_{tag}"]
    work = tmp_path / "o"
    work.mkdir()
    n = 400
    spec = {"kind": "http", "cap": n, "rate": 40, "head": 1024,
            "requests": [{"scheme": "http", "connect": f"{sub}.10", "port": 80, "path": f"/p{i}", "host": "t.lab"}
                         for i in range(n)]}
    (work / "spec.json").write_text(json.dumps(spec))
    sc = os.path.join(ROOT, "scripts")
    run = lambda a, **k: subprocess.run(a, capture_output=True, text=True, **k)  # noqa: E731
    try:
        run(["docker", "network", "create", "--internal", "--subnet", f"{sub}.0/24", net], check=True)
        run(["docker", "run", "-d", "--name", names[0], "--network", net, "--ip", f"{sub}.10", NGINX], check=True)
        run(["docker", "run", "-d", "--name", names[1], "--network", net, "--ip", f"{sub}.5", "-v", sc + ":/w:ro",
             "-v", str(work) + ":/o", PYIMG, "sleep", "infinity"], check=True)
        run(["docker", "run", "-d", "--name", names[2], "--network", "host", "--cap-add", "NET_RAW", "--cap-add",
             "NET_ADMIN", "-v", sc + ":/w:ro", "-v", str(work) + ":/o", PYIMG, "python", "/w/bridge_sniffer.py",
             f"{sub}.0", f"{sub}.5", f"{sub}.9", "/o/ev.log"], check=True)
        for _ in range(50):
            if (work / "ev.log").exists() and "# ts kernel" in (work / "ev.log").read_text():
                break
            time.sleep(0.2)
        # barrier (nhu Lab._barrier): sniffer phai THAY goi cua attacker truoc khi do -> lam nong toi khi co dong S
        warm = dict(spec, cap=1, requests=spec["requests"][:1])
        (work / "warm.json").write_text(json.dumps(warm))
        for _ in range(40):
            run(["docker", "exec", names[1], "python", "/w/attack_worker.py", "/o/warm.json", "/o/warm_res.json"])
            time.sleep(0.25)
            if any(x.startswith("S ") for x in (work / "ev.log").read_text().splitlines()):
                break
        time.sleep(0.5)
        off = len((work / "ev.log").read_text().splitlines())
        r = run(["docker", "exec", names[1], "python", "/w/attack_worker.py", "/o/spec.json", "/o/res.json"])
        assert r.returncode == 0, r.stderr
        time.sleep(1.5)
        res = json.load(open(work / "res.json"))
        allines = (work / "ev.log").read_text().splitlines()
        lines = [x for x in allines[:off] if x.startswith("#")] + allines[off:]
    finally:
        run(["docker", "rm", "-f"] + names)
        run(["docker", "network", "rm", net])
    keep = os.environ.get("RATE_EVLOG_DIR")             # kiem thanh phan dong ho: giu log sniffer + ket qua worker
    if keep:
        import shutil
        os.makedirs(keep, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%S")
        shutil.copy(work / "ev.log", os.path.join(keep, f"ev_{stamp}_{tag}.log"))
        shutil.copy(work / "res.json", os.path.join(keep, f"res_{stamp}_{tag}.json"))
    assert res["sent"] == n and res["rate"]["max_1s"] <= 41
    assert "# ts kernel" in lines and "# ts user" not in lines
    ev = RC.parse(lines)
    assert len(ev["S"]) == n                    # moi request = 1 ket noi (Connection: close)
    mx = RC.max_1s(lines)
    raw = RC._win([float(x.split()[4]) for x in lines if x.startswith("S ")])
    print("sniffer kernel-ts max_1s =", mx, "raw =", raw, "syn =", len(ev["S"]), "clock_steps =",
          [x["step_ms"] for x in RC.clock_steps(lines)], "per_second =", RC.per_second(lines)["units"])
    assert mx <= 41


# ---------------------------------------------------------------- lo do tran: cho RAM (khong bo)
@pytest.mark.skipif(sys.platform != "win32", reason="doc RAM trong qua API Windows (ctypes.windll)")
def test_batch_waits_for_ram_not_skip():
    import p4_ceiling_batch as BT
    vals, slept = iter([300, 350, 500]), []
    w = BT.wait_ram(free=lambda: next(vals), sleep=slept.append, poll=30, log=lambda *a, **k: None)
    assert w == 60 and slept == [30, 30]
    assert BT.wait_ram(free=lambda: 1000, sleep=slept.append) == 0
    assert BT.win_free_mb() > 0
