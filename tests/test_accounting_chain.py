"""P8: toc do hieu dung + khoang cach request, tach thoi gian quyet dinh / phat request, hach toan MOI run (ke ca
loi/OOM/invalid/bo do), chuoi bam run_manifest -> trich xuat -> CSV (sha256) -> bang (sua 1 o CSV -> bi tu choi)."""
import csv
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts"),
                os.path.join(ROOT, "tests")]

from reconf.gateway.audit import AuditLog  # noqa: E402
from reconf.lib import inventory as INV, library as L, ratecheck as RC, resources as RS, runner as RN  # noqa: E402
import p4_extract as EX  # noqa: E402
import p4_tables as TB  # noqa: E402


# ------------------------------------------------------------------ khoang cach / toc do
def test_gap_stats_units_rate_and_histogram():
    t0 = 1000.0
    lines = [f"S 10.0.0.5 80 {40000 + i} {t0 + i * 0.025:.6f}" for i in range(41)]     # 41 SYN, cach 25 ms
    lines += ["S 10.0.0.5 80 40000 1000.500000"]                                       # SYN phat lai: bo
    lines += ["# ts kernel", "M 1"]
    g = RC.gap_stats(lines)
    assert g["n"] == 41 and g["span_s"] == pytest.approx(1.0)
    assert g["mean_rate"] == pytest.approx(40.0)
    assert g["min_gap_s"] == pytest.approx(0.025, abs=1e-6)
    assert sum(g["hist"]) == 40
    assert g["hist"][RC.GAP_EDGES.index(0.025) + 1] + g["hist"][RC.GAP_EDGES.index(0.025)] == 40
    assert RC.gap_stats([])["n"] == 0 and RC.gap_stats([])["mean_rate"] is None


def test_dns_adds_units_and_quantiles():
    lines = [f"H 10.0.0.5 80 {i * 1.0:.6f}" for i in range(5)] + ["D 10.0.0.53 2.500000"]
    assert RC.request_times(lines) == [0.0, 1.0, 2.0, 2.5, 3.0, 4.0]
    h = RC.gap_hist([0.5, 0.5, 1.0, 1.0, 1.0])
    assert RC.hist_quantile(h, 0.5) == 2.0 and RC.hist_quantile(h, 0.2) == 1.0
    assert RC.hist_quantile(RC.gap_hist([20.0]), 0.5) == float("inf")


# ------------------------------------------------------------------ thoi gian quyet dinh vs phat request + AuditLog
def _fake():
    from test_p4_library import FakeLab
    return FakeLab


@pytest.mark.skipif(not os.path.isdir(RS.WL_DIR), reason="chua build wordlist")
def test_run_policy_separates_decision_and_issue_time_and_audits(tmp_path, monkeypatch):
    from v2 import generate as g
    FakeLab = _fake()
    monkeypatch.setattr(RS, "nuclei_allowlist", lambda: {"groups": {"tech": {"requests": 3}, "exposure": {"requests": 3}}})
    m = g.resolve("t01", 1)
    audit = AuditLog(str(tmp_path / "lib_audit.jsonl"), anchor_path=str(tmp_path / "anchors.jsonl"))
    st = L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"])
    log, spent, stop = RN.run_policy(FakeLab(m, tmp_path), st, m, 10 ** 9, "fixed", audit=audit)
    ex = [e for e in log if e["decision"] == "ok"]
    assert ex and all({"decide_s", "issue_s", "apply_s"} <= set(e["timing"]) for e in ex)
    s = RN.timing_summary(log, wall_s=12.0)
    assert s["n_actions"] == len(ex) and s["units"] == sum(e["target_units"] for e in ex)
    assert s["decide_s"] == pytest.approx(sum(e["timing"]["decide_s"] for e in ex), abs=1e-3)
    assert s["effective_rate_wall"] == round(s["units"] / 12.0, 3)
    assert len(s["gaps"]["hist"]) == len(RC.GAP_EDGES) + 1
    audit.anchor("r1")
    assert audit.verify_with_anchor()
    assert sum(1 for _ in open(audit.path, encoding="utf-8")) == len(log)        # moi quyet dinh 1 dong


# ------------------------------------------------------------------ hach toan run
def test_inventory_counts_every_started_run_and_flags_over_5_percent(tmp_path):
    p = str(tmp_path / "run_inventory.jsonl")
    for i in range(19):
        INV.start(p, f"a{i}", "library_fixed", "t01", "t01-s1")
        INV.end(p, f"a{i}", "ok")
    INV.start(p, "bad", "library_fixed", "t01", "t01-s2")
    INV.end(p, "bad", "invalid_m4", oom_killed=["x"])              # 1/20 = 5 % -> CHUA vuot
    INV.start(p, "b0", "library_fixed", "t02", "t02-s1")
    INV.end(p, "b0", "ok")
    INV.start(p, "b1", "library_fixed", "t02", "t02-s2")            # khong co end: tien trinh chet -> aborted
    rows = {(r["policy"], r["topology"]): r for r in INV.summarize(p)}
    assert rows[("library_fixed", "t01")]["started"] == 20 and rows[("library_fixed", "t01")]["warn"] is False
    t2 = rows[("library_fixed", "t02")]
    assert t2["by_status"] == {"aborted": 1, "ok": 1} and t2["discard_rate"] == 0.5 and t2["warn"] is True
    INV.start(p, "a20", "library_fixed", "t01", "t01-s1")
    INV.end(p, "a20", "error")                                       # 2/21 > 5 % -> canh bao
    assert {(r["policy"], r["topology"]): r for r in INV.summarize(p)}[("library_fixed", "t01")]["warn"] is True
    INV.write_csv(INV.summarize(p), str(tmp_path / "s.csv"))
    assert "CANH_BAO" in open(tmp_path / "s.csv", encoding="utf-8").read()


def test_run_batch_records_start_and_end_even_on_exception(tmp_path):
    import p4_run
    path = str(tmp_path / "variants.json")

    def ok(tid, seed, **kw):
        return {"template": tid, "seed": seed, "status": "invalid_rate"}

    rc, _ = p4_run.run_batch([("t01", 1)], "lib", runner=ok, path=path)
    assert rc == 1

    def boom(tid, seed, **kw):
        raise RuntimeError("bug")

    with pytest.raises(RuntimeError):
        p4_run.run_batch([("t02", 1)], "lib", runner=boom, path=path)
    runs = INV.load(str(tmp_path / "run_inventory.jsonl"))
    assert sorted(r["status"] for r in runs.values()) == ["error", "invalid_rate"]


# ------------------------------------------------------------------ chuoi bam
def _export(tmp_path):
    exp = tmp_path / "exp"
    e = exp / "t01-s1"
    e.mkdir(parents=True)
    audit = AuditLog(str(e / "lib_audit.jsonl"), anchor_path=str(tmp_path / "anchors.jsonl"))
    audit.append({"i": 0, "action": "http_probe", "decision": "ok"})
    anc = audit.anchor("p4:t01-s1")
    (e / "run_manifest.json").write_text(json.dumps({"variant": "t01-s1", "mode": "ceiling", "commit": "c0ffee",
                                                     "manifest_sha256": "m", "library_config_sha256": "l",
                                                     "audit_anchor": anc}))
    (e / "lib_result.json").write_text(json.dumps({"C_lib_actual": 10, "wall_s": 3.0}))
    (e / "gt.json").write_text(json.dumps({"facts": [{"type": "ip", "value": "10.0.0.5", "attributes": {}}]}))
    (e / "attacker_facts.json").write_text(json.dumps([{"type": "ip", "value": "10.0.0.5"}]))
    out = tmp_path / "tables" / "runs.csv"
    EX.extract(str(exp), str(out), anchors=str(tmp_path / "anchors.jsonl"), base=str(tmp_path))
    return exp, out


def test_chain_extract_then_table_ok(tmp_path):
    exp, out = _export(tmp_path)
    rows = list(csv.DictReader(open(out, encoding="utf-8")))
    assert rows[0]["audit_verified"] == "ok" and rows[0]["commit"] == "c0ffee" and rows[0]["macro"] == "1.0"
    chain = json.load(open(str(out) + ".chain.json", encoding="utf-8"))
    assert "exp/t01-s1/run_manifest.json" in chain["inputs"] and chain["extract_script_sha256"]
    md = TB.render(str(out), deep=True, base=str(tmp_path))
    assert "t01-s1" in open(md, encoding="utf-8").read()


def test_editing_one_csv_cell_is_rejected(tmp_path):
    _, out = _export(tmp_path)
    s = open(out, encoding="utf-8").read()
    open(out, "w", encoding="utf-8", newline="").write(s.replace(",1.0,", ",0.9,", 1))
    with pytest.raises(TB.HashChainError, match="CSV bi sua"):
        TB.render(str(out), base=str(tmp_path))


def test_editing_an_input_after_extract_is_rejected_in_deep_mode(tmp_path):
    exp, out = _export(tmp_path)
    (exp / "t01-s1" / "lib_result.json").write_text(json.dumps({"C_lib_actual": 9, "wall_s": 3.0}))
    TB.verify(str(out), base=str(tmp_path))                       # CSV van nguyen
    with pytest.raises(TB.HashChainError, match="dau vao bi sua"):
        TB.verify(str(out), deep=True, base=str(tmp_path))


def test_missing_chain_file_is_rejected(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("a,b\n1,2\n")
    with pytest.raises(TB.HashChainError, match="thieu"):
        TB.verify(str(p))


def test_tampered_audit_is_reported_not_ok(tmp_path):
    exp, out = _export(tmp_path)
    ap = exp / "t01-s1" / "lib_audit.jsonl"
    ap.write_text(ap.read_text().replace("http_probe", "ports_web"))
    EX.extract(str(exp), str(out), anchors=str(tmp_path / "anchors.jsonl"), base=str(tmp_path))
    assert list(csv.DictReader(open(out, encoding="utf-8")))[0]["audit_verified"] == "SAI"


def test_chain_is_stable_across_line_ending_checkout(tmp_path):
    """Git co the checkout file van ban voi CRLF hoac LF: chuoi bam khong duoc vo; sua NOI DUNG van bi phat hien."""
    exp, out = _export(tmp_path)
    for p in [out, exp / "t01-s1" / "lib_result.json", exp / "t01-s1" / "run_manifest.json"]:
        b = open(p, "rb").read().replace(b"\r\n", b"\n")
        open(p, "wb").write(b.replace(b"\n", b"\r\n"))
    TB.verify(str(out), deep=True, base=str(tmp_path))
    s = open(out, "rb").read()
    open(out, "wb").write(s.replace(b",1.0,", b",0.9,", 1))
    with pytest.raises(TB.HashChainError):
        TB.verify(str(out), base=str(tmp_path))
