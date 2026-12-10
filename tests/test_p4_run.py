"""p4_run: fail-fast cho lo nhieu bien the."""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import p4_run as P  # noqa: E402
sys.path.insert(0, os.path.join(ROOT, "tests"))


def _runner(bad):
    calls = []

    def run(tid, seed, lib=False, prefix=False):
        calls.append((tid, seed))
        if (tid, seed) in bad:
            return {"template": tid, "seed": seed, "status": "error", "error": "ngan",
                    "traceback": "Traceback (most recent call last):\nKeyError: 'v2_dns'\n"}
        return {"template": tid, "seed": seed, "status": "ok"}
    return run, calls


def test_fail_fast_stops_batch_prints_full_traceback_and_keeps_old_rows(tmp_path, capsys):
    path = tmp_path / "variants.json"
    old = [{"template": "t01", "seed": 2, "status": "ok", "ram_mib": 123}]
    path.write_text(json.dumps(old), encoding="utf-8")
    run, calls = _runner({("t01", 2)})
    rc, done = P.run_batch([("t01", 1), ("t01", 2), ("t02", 1)], "lib", runner=run, path=str(path))
    assert rc == 1 and calls == [("t01", 1), ("t01", 2)]             # t02 KHONG chay
    err = capsys.readouterr().err
    assert "FAIL-FAST" in err and "KeyError: 'v2_dns'" in err and "Traceback (most recent call last)" in err
    rows = {(x["template"], x["seed"]): x for x in json.loads(path.read_text(encoding="utf-8"))}
    assert rows[("t01", 2)]["ram_mib"] == 123 and rows[("t01", 1)]["status"] == "ok"   # dong da do khong bi ghi de


def test_keep_going_runs_all_but_exit_code_reports_failure(tmp_path):
    run, calls = _runner({("t01", 2)})
    rc, done = P.run_batch([("t01", 1), ("t01", 2), ("t02", 1)], "lib", fail_fast=False, runner=run,
                           path=str(tmp_path / "v.json"))
    assert calls == [("t01", 1), ("t01", 2), ("t02", 1)] and rc == 1
    assert [d[2] for d in done] == ["ok", "error", "ok"]


def test_disk_stop_always_stops(tmp_path):
    def run(tid, seed, lib=False, prefix=False):
        return {"template": tid, "seed": seed, "status": "DUNG: C: con 5.0 GB"}
    rc, done = P.run_batch([("t01", 1), ("t01", 2)], "lib", fail_fast=False, runner=run, path=str(tmp_path / "v.json"))
    assert rc == 1 and len(done) == 1


def test_any_restart_or_oom_marks_run_invalid_m4():
    ok = {"v2_shop": {"restarts": 0, "oom_killed": False, "exit_code": 0, "status": "running"}}
    assert P.validity(ok) == ("ok", {})
    v, bad = P.validity({**ok, "v2_proxy": {"restarts": 1, "oom_killed": False, "exit_code": 0, "status": "running"}})
    assert v == "invalid_m4" and list(bad) == ["v2_proxy"]
    v, bad = P.validity({"v2_shop": {"restarts": 0, "oom_killed": True, "exit_code": 137, "status": "exited"}})
    assert v == "invalid_m4"


def test_container_states_parses_docker_inspect(monkeypatch):
    class R:
        stdout = "/v2_shop|2|true|137|running\n/v2_dns|0|false|0|running\n"
    monkeypatch.setattr(P, "sh", lambda cmd, check=True: R())
    st = P.container_states(["v2_shop", "v2_dns"])
    assert st["v2_shop"] == {"restarts": 2, "oom_killed": True, "exit_code": 137, "status": "running"}
    assert P.validity(st)[0] == "invalid_m4"


def test_disk_guard_threshold(monkeypatch):
    monkeypatch.setattr(P.PV, "free_c_gb", lambda: 5.99)
    assert P.disk_guard().startswith("DUNG")
    monkeypatch.setattr(P.PV, "free_c_gb", lambda: 6.0)
    assert P.disk_guard() is None


def test_first_divergence_points_at_action_and_missing_pages():
    def e(i, facts, pages=None, cands="a"):
        return {"i": i, "action": "crawl_deep", "target": "https://s:443", "new_facts": facts,
                "state_digest": {"cands": cands}, "pages_digest": pages}
    full = [e(0, [["endpoint", "x"]]), e(1, [["endpoint", "/q/j.url"], ["endpoint", "/l"]],
                                         [["/q/j.url", 200, 5, "ab"], ["/l", 200, 3, "cd"]])]
    small = [e(0, [["endpoint", "x"]]), e(1, [["endpoint", "/l"]], [["/l", 200, 3, "cd"]], cands="b")]
    d = P.first_divergence(full, small)
    assert d["i"] == 1 and d["facts_only_full"] == [["endpoint", "/q/j.url"]]
    assert d["pages_only_full"] == [["/q/j.url", 200, 5, "ab"]] and "state_digest" in d["fields"]
    assert P.first_divergence(full, full) is None


# ---------------------------------------------------------------- test tien to co dieu kien (P4 muc 2)
def _ent(i, obs, facts=(), action="crawl_deep", target="https://s:443"):
    return {"i": i, "action": action, "target": target, "obs": obs, "new_facts": [list(f) for f in facts]}


def test_prefix_verdict_rules():
    o = [[["http", "/a"], [200, 5, "aa", False]], [["http", "/b"], [200, 7, "bb", False]]]
    full = [_ent(0, o, [("endpoint", "/a"), ("endpoint", "/b")])]
    F = {("endpoint", "/a"), ("endpoint", "/b")}
    assert P.prefix_verdict(full, [_ent(0, o)], F, F) == {"ok": True, "mode": "exact"}
    # cung quan sat, fact khac -> TRUOT (khong co bang chung phia muc tieu)
    v = P.prefix_verdict(full, [_ent(0, o)], F, {("endpoint", "/a")})
    assert not v["ok"] and v["reason"] == "facts_differ_without_observation_difference"
    # cung request, than khac + short -> DAT co dieu kien, ghi request + bang chung
    o2 = [o[0], [["http", "/b"], [200, 3, "cc", True]]]
    v = P.prefix_verdict(full, [_ent(0, o2)], F, {("endpoint", "/a")})
    assert v["ok"] and v["mode"] == "target_divergence" and v["request"] == ["http", "/b"]
    assert set(v["evidence"]) == {"short", "body_hash"} and v["j"] == 1
    # request khac ma chua co quan sat nao khac truoc do -> TRUOT
    o3 = [o[0], [["http", "/c"], [200, 7, "bb", False]]]
    v = P.prefix_verdict(full, [_ent(0, o3)], F, F)
    assert not v["ok"] and v["reason"] == "request_differs_without_target_evidence"
    # thu tu action khac -> TRUOT
    v = P.prefix_verdict(full, [_ent(0, o, target="https://t:443")], F, F)
    assert not v["ok"] and v["reason"] == "action_sequence_differs"


def _listing_server(bodies, extra):
    """Server gia: moi ket noi tra body ke tiep cua danh sach, Content-Length = len(than day du) + extra."""
    import socket, threading
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    full_len = max(len(b) for b in bodies.values())

    def run():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            req = c.recv(65536).decode("latin1")
            path = req.split(" ")[1]
            b = bodies.get(path, b"<html>404</html>")
            cl = (full_len + extra) if path in bodies else len(b)
            st = b"200 OK" if path in bodies else b"404 Not Found"
            c.sendall(b"HTTP/1.1 " + st + b"\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % cl + b)
            c.close()
    threading.Thread(target=run, daemon=True).start()
    return s


def _crawl_entry(port, i=0):
    """Chay crawl that (attack_worker + labhttp) qua plan/apply cua thu vien -> entry co obs + new_facts."""
    sys.path.insert(0, os.path.join(ROOT, "src"))
    from reconf.lib import library as L, runner as RN
    import attack_worker as W
    k = f"http://127.0.0.1:{port}"
    st = L.State("example.lab", "10.10.0.53", ["127.0.0.0/8"])
    st.origins[k] = {"ip": "127.0.0.1", "live": True}
    st.cands[k] = {"/ftp/quarantine"}
    p = L.params(st, "crawl_shallow", k)
    pl = L.plan(st, "crawl_shallow", k, p, {"passive": {}})
    out = {"result": W.do_crawl(pl.spec, W.Meter(pl.spec["cap"]))}
    pl.apply(out["result"])
    return _ent(i, RN.observations("crawl", out), action="crawl_shallow", target=k), set(st.facts)


LISTING = (b'<html><ul id="files"><li><a href="/ftp/quarantine/j1.url">j1</a></li>'
           b'<li><a href="/ftp/quarantine/j2.url">j2</a></li></ul></html>')


def test_prefix_offline_overdeclared_truncated_listing_passes_with_target_evidence():
    """Juice khai Content-Length thua (+28) va proxy cat duoi o run nho -> DAT co dieu kien, bang chung short+hash."""
    srv = _listing_server({"/ftp/quarantine": LISTING}, extra=28)
    full, F = _crawl_entry(srv.getsockname()[1])
    srv.close()
    cut = LISTING[:LISTING.index(b"<li>")]                       # duoi bi cat: mat link j1, j2
    srv = _listing_server({"/ftp/quarantine": cut}, extra=28 + len(LISTING) - len(cut))
    small, S = _crawl_entry(srv.getsockname()[1])
    srv.close()
    assert F != S
    k = full["target"]
    small["target"] = k                                           # cung origin logic (cong ngau nhien cua server gia)
    small["obs"] = [[o[0], o[1]] for o in small["obs"]]
    v = P.prefix_verdict([full], [small], {f for f in F}, {f for f in S})
    assert v["ok"] and v["mode"] == "target_divergence", v
    assert "short" in v["evidence"] and "body_hash" in v["evidence"] and v["request"] == ["http", "/ftp/quarantine"]


def test_prefix_offline_same_bodies_but_different_facts_fails():
    """Server tra than GIONG HET (khong short, cung hash) ma fact khac (loi phia code) -> TRUOT."""
    srv = _listing_server({"/ftp/quarantine": LISTING}, extra=0)
    port = srv.getsockname()[1]
    full, F = _crawl_entry(port)
    small, S = _crawl_entry(port)
    srv.close()
    assert full["obs"] == small["obs"] and not any(o[1][3] for o in full["obs"])
    lst = {f for f in S if f[0] == "exposure" and f[1].startswith("dir_listing:")}
    assert lst
    S2 = set(S) - lst                                             # mo phong loi khong tat dinh phia code
    v = P.prefix_verdict([full], [small], F, S2)
    assert not v["ok"] and v["reason"] == "facts_differ_without_observation_difference", v
    assert P.prefix_verdict([full], [small], F, S)["mode"] == "exact"


def test_prefix_test_end_to_end_on_fake_lab(tmp_path, monkeypatch):
    """Nhanh prefix_test day du (run_policy B_max -> 2 run nho -> prefix.json co verdict, log co digest) tren lab gia."""
    import test_p4_library as T
    if not T.HAVE_WL:
        import pytest
        pytest.skip("chua build wordlist")
    monkeypatch.setattr(T.RS, "nuclei_allowlist", lambda: {"groups": {"tech": {"requests": 3},
                                                                       "exposure": {"requests": 3}}})
    monkeypatch.setattr(P, "disk_guard", lambda: None)
    m = T.g.resolve("t01", 1)
    lab = T.FakeLab(m, tmp_path)
    st = T.L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"])
    logp = tmp_path / "lib_log.jsonl"
    log, spent, stop = T.RN.run_policy(lab, st, m, 10 ** 9, "fixed", log_path=str(logp))
    rows = P.prefix_test(lab, m, log, str(tmp_path))
    assert [r["verdict"]["mode"] for r in rows] == ["exact", "exact"] and all(r["verdict"]["ok"] for r in rows)
    disk = [json.loads(x) for x in open(logp, encoding="utf-8")]
    assert all("obs" not in e and "obs_sha" in e and "state_digest" in e for e in disk)
    assert all("obs" in e for e in log if e["decision"] == "ok")
    assert (tmp_path / "prefix.json").exists() and (tmp_path / "prefix_log_0.2.jsonl").exists()


def test_invalid_run_is_persisted_with_container_states(tmp_path):
    """Hoi quy run song song t01-s1 (invalid_m4, v2_shop restart 3): run khong hop le phai duoc LUU day du
    (container/restart/OOM) vao variants_failed.json, khong ghi de dong hop le trong variants.json."""
    def run(tid, seed, lib=False, prefix=False):
        return {"template": tid, "seed": seed, "status": "invalid_m4", "restarts": {"v2_shop": 3},
                "containers": {"v2_shop": {"restarts": 3, "oom_killed": False, "exit_code": 134, "status": "running"}}}
    path = tmp_path / "variants.json"
    rc, _ = P.run_batch([("t01", 1)], "lib", runner=run, path=str(path))
    assert rc == 1 and not path.exists()
    failed = json.loads((tmp_path / "variants_failed.json").read_text(encoding="utf-8"))
    assert failed[0]["containers"]["v2_shop"]["exit_code"] == 134 and "failed_at" in failed[0]
