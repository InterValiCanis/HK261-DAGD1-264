"""Hieu chuan nhieu may: calibrate (GT x2 + do tran, goi calib) va compare_runs --calib (GT/fact/chi phi/toc do/goi
rot theo may, trang bi cat bao rieng); attacker ghi trang liet ke bi cat."""
import copy, json, os, sys
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import calibrate as CA  # noqa: E402
import compare_runs as CR  # noqa: E402
from reconf.lib import library as L  # noqa: E402

GT = {"schema": "range-v2/gt/2", "counts": {"ip": 1, "endpoint": 2},
      "facts": [{"type": "ip", "value": "10.10.0.68", "attributes": {}},
                {"type": "endpoint", "value": "http://10.10.0.68:9000/", "attributes": {"route": "/"}},
                {"type": "endpoint", "value": "https://store.example.lab/support/logs/access.log.{date}",
                 "attributes": {"route": "/support/logs/access.log.{date}"}}],
      "waf_protected": {"counts": {}}, "oracle": {"requests": 1}}


def _shift(obj, k):
    """Gia lap may dung khe k: IP 10.10.x -> 10.(10+10k).x."""
    return json.loads(json.dumps(obj).replace("10.10.", f"10.{10 + 10 * k}."))


def _pkg(root, mid, slot=1, cost=100, rate=40, drops=0, gt_extra=False, facts_extra=False, stable=True):
    d = os.path.join(root, "calib", mid)
    os.makedirs(d)
    g = copy.deepcopy(GT)
    if gt_extra:
        g["facts"].append({"type": "endpoint", "value": "https://x.example.lab/a", "attributes": {}})
    for i in (1, 2):
        json.dump(_shift(g, slot), open(os.path.join(d, f"gt_run{i}.json"), "w"))
    facts = [{"type": "ip", "value": "10.10.0.68"}] + ([{"type": "endpoint", "value": "http://e/"}] if facts_extra else [])
    json.dump(_shift(facts, slot), open(os.path.join(d, "attacker_facts.json"), "w"))
    json.dump({"C_lib_actual": cost, "wall_s": 50.0, "library_config_sha256": "c" * 64,
               "listing_truncated": {"n": 2}}, open(os.path.join(d, "lib_result.json"), "w"))
    json.dump({"rate_check": {"worker_net_max_1s": rate, "threshold_worker": 41},
               "sniffer": {"kernel_drops": drops}}, open(os.path.join(d, "run_manifest.json"), "w"))
    json.dump({"machine_id": mid, "commit": "a" * 40, "slot": slot, "gt_stable": stable,
               "oracle_listing_source": [[{"url": "u"}] * 4, [{"url": "u"}] * 4],
               "ceiling": {"status": "ok", "library_config_sha256": "c" * 64, "listing_truncated": 2}},
              open(os.path.join(d, "calib.json"), "w"))
    return d


def test_calib_three_machines_pass_after_slot_ip_mapping(tmp_path):
    srcs = [_pkg(str(tmp_path), "may-nha", slot=1), _pkg(str(tmp_path), "azure", slot=2),
            _pkg(str(tmp_path), "oracle", slot=0)]
    items = [(m, CR.load_calib(d)) for m, d in CR.calib_sources(srcs, from_dirs=True)]
    rep = CR.compare_calib(items)
    assert rep["ok"], rep
    md = CR.render_calib(rep)
    assert "KET QUA: DAT" in md and "| azure | DAT |" in md and "[4, 4] | 2 |" in md      # trang bi cat bao rieng


def test_calib_flags_each_deviation(tmp_path):
    ref = _pkg(str(tmp_path / "a"), "may-nha")
    cases = {"cost_equal": dict(cost=101), "worker_rate": dict(rate=42), "drops_zero": dict(drops=3),
             "gt_equal": dict(gt_extra=True), "facts_equal": dict(facts_extra=True),
             "gt_stable_on_machine": dict(stable=False)}
    for i, (check, kw) in enumerate(cases.items()):
        other = _pkg(str(tmp_path / f"b{i}"), "azure", slot=2, **kw)
        rep = CR.compare_calib([("may-nha", CR.load_calib(ref)), ("azure", CR.load_calib(other))])
        row = rep["rows"][1]
        assert not rep["ok"] and not row["checks"][check], check
        assert [c for c, v in row["checks"].items() if not v] == [check]
        assert "**LECH**" in CR.render_calib(rep)


def test_drops_unmeasured_is_deviation(tmp_path):
    d = _pkg(str(tmp_path), "may-nha")
    man = json.load(open(os.path.join(d, "run_manifest.json")))
    man["sniffer"]["kernel_drops"] = None
    json.dump(man, open(os.path.join(d, "run_manifest.json"), "w"))
    x = CR.load_calib(d)
    assert not CR.compare_calib([("may-nha", x), ("b", x)])["rows"][0]["checks"]["drops_zero"]


class FakeP:
    def __init__(self, tmp, gts, statuses=("ok", "ok")):
        self.EXP, self.tmp, self.gts, self.st, self.calls = None, tmp, list(gts), list(statuses), []

    def one(self, tid, seed, lib=False, mode="full"):
        i = len(self.calls)
        self.calls.append((tid, seed, lib, mode))
        e = os.path.join(self.EXP, "slots", "s1", f"{tid}-s{seed}")
        os.makedirs(e, exist_ok=True)
        json.dump(self.gts[i], open(os.path.join(e, "gt.json"), "w"))
        open(os.path.join(e, "gt_audit.jsonl"), "w").write('{"kind": "listing_source", "url": "u", "source": "backend"}\n')
        return {"status": self.st[i], "export_dir": e, "warmup": {"ready": {"juice-shop": 1}}}


def test_gt_twice_identical_and_dated(tmp_path, monkeypatch):
    monkeypatch.setattr(CA, "WORK", str(tmp_path))
    P = FakeP(tmp_path, [GT, dict(GT, oracle={"requests": 9})])           # khoi 'oracle' khac -> bo qua
    ok, cmp, runs = CA.gt_twice(P, 180, sleep=lambda s: None)
    assert ok and cmp["identical"] and cmp["dated_log"] == [True, True]
    assert P.calls == [("t01", 1, False, "ceiling")] * 2


def test_gt_twice_detects_drift_and_missing_dated_log(tmp_path, monkeypatch):
    monkeypatch.setattr(CA, "WORK", str(tmp_path))
    g2 = dict(GT, facts=GT["facts"][:2], counts={"ip": 1, "endpoint": 1})
    ok, cmp, _ = CA.gt_twice(FakeP(tmp_path, [GT, g2]), 0, sleep=lambda s: None)
    assert not ok and not cmp["identical"] and cmp["dated_log"] == [True, False]


def test_package_contents(tmp_path, monkeypatch):
    monkeypatch.setattr(CA, "WORK", str(tmp_path / "w"))
    P = FakeP(tmp_path, [GT, GT])
    ok, cmp, runs = CA.gt_twice(P, 0, sleep=lambda s: None)
    d, s = CA.package("azure", runs, None, cmp, 1, 180, "a" * 40, dest=str(tmp_path / "pkg"))
    assert sorted(os.listdir(d))[:4] == ["calib.json", "gt_audit_run1.jsonl", "gt_audit_run2.jsonl", "gt_run1.json"]
    assert s["gt_stable"] and s["oracle_listing_source"] == [[{"url": "u", "front_length": None, "front_declared": None,
                                                               "entries_front": None, "entries_backend": None,
                                                               "source": "backend"}]] * 2
    assert CA.branch("azure") == "results/azure-calib"


def test_attacker_records_truncated_listing():
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/16"])
    body = "<title>listing directory /ftp</title><ul id=\"files\"><li><a href=\"/ftp/a.md\">a</a></li></ul>"
    o = "https://store.example.lab:443"
    L.record_http(st, "dirlist_expand", o, "/ftp", {"status": 200, "body_head": body, "length": 7879,
                                                    "declared_length": 9624, "short": True})
    L.record_http(st, "dirlist_expand", o, "/ok", {"status": 200, "body_head": body, "short": False})
    assert st.listing_truncated == {(o, "/ftp"): {"length": 7879, "declared": 9624, "short": True, "truncated": False,
                                                  "entries": 1, "listing_source": "front_truncated",
                                                  "action": "dirlist_expand"}}
    import p4_run as P
    assert P.listing_truncated_report(st)["n"] == 1


class FailP(FakeP):
    """Run GT loi (nhu tren VM: {"error": "gt run1: error"}) -> co traceback, KHONG co gt.json."""

    def one(self, tid, seed, lib=False, mode="full"):
        self.calls.append((tid, seed, lib, mode))
        tb = "Traceback (most recent call last):\n" + "  x\n" * 2000 + "RuntimeError: khong healthy sau 900s"
        return {"status": "error", "export_dir": os.path.join(self.EXP, "khong_co"), "error": tb[-2500:],
                "traceback": tb}


def test_failed_gt_run_keeps_traceback_prints_and_packages(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(CA, "WORK", str(tmp_path / "w"))
    ok, cmp, runs = CA.gt_twice(FailP(tmp_path, [GT, GT]), 0, sleep=lambda s: None)
    assert not ok and cmp["error"] == "gt run1: error"
    assert cmp["detail"].endswith("RuntimeError: khong healthy sau 900s") and len(cmp["detail"]) == CA.DETAIL_MAX
    line = json.loads(CA.status_line(ok, cmp))
    assert line["detail"].endswith("khong healthy sau 900s")
    d, s = CA.package("azure", runs, None, cmp, 1, 180, "a" * 40, dest=str(tmp_path / "pkg"))  # thieu file -> van goi
    assert s["gt_compare"]["detail"].endswith("khong healthy sau 900s")
    assert s["missing_files"] == ["gt_run1.json", "gt_audit_run1.jsonl"] and s["runs"][0]["status"] == "error"
    assert json.load(open(os.path.join(d, "calib.json")))["gt_compare"]["detail"] == cmp["detail"]


def test_commit_branch_git_error_shows_stderr(tmp_path):
    import export_results as ER
    with pytest.raises(ER.GitError) as ei:
        ER.git(["rev-parse", "HEAD"], str(tmp_path))                       # khong phai repo git
    assert "rc=128" in str(ei.value) and "not a git repository" in str(ei.value).lower()


def test_commit_branch_without_identity_reports_git_stderr(tmp_path, monkeypatch):
    import subprocess
    import export_results as ER
    repo = tmp_path / "r"
    repo.mkdir()
    run = lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True, check=True)  # noqa: E731
    run("init", "-q")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "x")
    for k in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "empty.gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("EMAIL", "")
    run("config", "user.useConfigOnly", "true")
    with pytest.raises(ER.GitError) as ei:
        ER.commit_branch(str(repo), "results/x-calib", lambda wt: open(os.path.join(wt, "a.txt"), "w").write("1"), "m")
    assert "commit" in str(ei.value) and ("user.email" in str(ei.value) or "identity" in str(ei.value).lower())


def _row(checks_bad=("cost_equal",), extra=(), missing=(), cost=None):
    ck = {k: True for k in ("commit", "config", "gt_stable_on_machine", "gt_equal", "ceiling_ok", "facts_equal",
                            "cost_equal", "worker_rate", "drops_zero")}
    for k in checks_bad:
        ck[k] = False
    return {"checks": ck, "ok": False, "facts_extra": list(extra), "facts_missing": list(missing),
            "cost_diff_by_action": cost or {}}


def test_nondet_label_only_when_all_deviations_declared():
    nd = CR.load_nondet()                                   # file khai bao that (TASK 10)
    ids = {x["id"] for x in nd["sources"]}
    assert ids == {"nuclei_payload_concurrency", "juice_truncated_listing"}
    azure = _row(("facts_equal", "cost_equal"),
                 extra=[("endpoint", "https://store.example.lab/api-docs/swagger.yaml"),
                        ("exposure", "api_docs:https://store.example.lab/api-docs/swagger.yaml")],
                 missing=[("endpoint", "https://store.example.lab/api-docs/swagger.json")],
                 cost={"crawl_deep": -4, "nuclei_exposure_info": -7, "nuclei_tech": 1})
    ok, why = CR.explain_deviation(azure, nd)
    assert ok and "nuclei_payload_concurrency" in why and "juice_truncated_listing" in why
    assert CR.explain_deviation(_row(cost={"crawl_deep": -4}), nd)[0]
    assert CR.explain_deviation(_row(extra=[("endpoint", "https://store.example.lab/ftp/quarantine/x.url")],
                                     checks_bad=("facts_equal",)), nd)[0]
    # ngoai danh sach -> khong gan nhan
    assert not CR.explain_deviation(_row(cost={"nuclei_tech": 8}), nd)[0]              # vuot nguong 7
    assert not CR.explain_deviation(_row(cost={"cd_api": 1}), nd)[0]                   # action khong khai
    assert not CR.explain_deviation(_row(extra=[("endpoint", "https://store.example.lab/rest/x")],
                                         checks_bad=("facts_equal",)), nd)[0]
    assert not CR.explain_deviation(_row(checks_bad=("gt_equal", "cost_equal"), cost={"nuclei_tech": 1}), nd)[0]


def test_nondet_label_does_not_change_verdict(tmp_path):
    ref = {"calib": {"commit": "c", "gt_stable": True, "ceiling": {"status": "ok", "library_config_sha256": "h",
                                                                    "rate_check": {"worker_net_max_1s": 40}}},
           "gt": {"facts": [1], "counts": {}}, "facts": {("ip", "1")}, "man": {"sniffer": {"kernel_drops": 0}},
           "lib": {"C_lib_actual": 10, "per_action": {"nuclei_tech": {"actual": 5}}}}
    other = copy.deepcopy(ref)
    other["lib"] = {"C_lib_actual": 11, "per_action": {"nuclei_tech": {"actual": 6}}}
    rep = CR.compare_calib([("a", ref), ("b", other)])
    b = rep["rows"][1]
    assert not rep["ok"] and not b["ok"] and b["nondet_ok"] and b["cost_diff_by_action"] == {"nuclei_tech": 1}
    assert "LECH" in CR.render_calib(rep) and CR.NONDET_LABEL in CR.render_calib(rep)


def _pkg_dev(root, mid, slot, facts_missing=(), per_action=None, cost=100):
    d = _pkg(root, mid, slot=slot, cost=cost)
    if facts_missing or per_action is not None:
        lr = json.load(open(os.path.join(d, "lib_result.json")))
        lr["per_action"] = {a: {"actual": v} for a, v in (per_action or {}).items()}
        json.dump(lr, open(os.path.join(d, "lib_result.json"), "w"))
    return d


def test_calib_exempts_only_target_side_declared_source(tmp_path):
    """SUA GIAO THUC (SV 12/12 02:44): lech CHI thuoc 4 trang liet ke Juice (exempt_calib) -> DAT; moi lech khac LECH."""
    ref = _pkg_dev(str(tmp_path / "a"), "may-nha", 1, per_action={"crawl_deep": 10, "nuclei_tech": 5})
    ok = _pkg_dev(str(tmp_path / "b"), "oracle", 2, per_action={"crawl_deep": 6, "nuclei_tech": 5}, cost=96)
    items = [("may-nha", CR.load_calib(ref)), ("oracle", CR.load_calib(ok))]
    items[1][1]["facts"] = set(items[0][1]["facts"]) - set()
    items[0][1]["facts"] = set(items[0][1]["facts"]) | {("endpoint", "https://store.example.lab/ftp/quarantine/a.url")}
    rep = CR.compare_calib(items)
    r = rep["rows"][1]
    assert rep["ok"] and not rep["ok_strict"] and r["exempt"] == {"facts": 1, "requests": 4, "by_action": {"crawl_deep": -4}}
    md = CR.render_calib(rep)
    assert "dat tuyet doi NGOAI nguon da khai" in md and "| oracle | 4 | 1 |" in md
    # lech ngoai 4 trang -> LECH
    items[0][1]["facts"] |= {("endpoint", "https://store.example.lab/other")}
    assert not CR.compare_calib(items)["ok"]
    # chi phi Nuclei (nguon cong cu, KHONG mien) -> LECH
    bad = _pkg_dev(str(tmp_path / "c"), "azure", 2, per_action={"crawl_deep": 10, "nuclei_tech": 3}, cost=98)
    assert not CR.compare_calib([("may-nha", CR.load_calib(ref)), ("azure", CR.load_calib(bad))])["ok"]
    # chenh tong khong quy ve action -> LECH
    tot = _pkg_dev(str(tmp_path / "d"), "azure", 2, per_action={"crawl_deep": 10, "nuclei_tech": 5}, cost=101)
    assert not CR.compare_calib([("may-nha", CR.load_calib(ref)), ("azure", CR.load_calib(tot))])["ok"]
