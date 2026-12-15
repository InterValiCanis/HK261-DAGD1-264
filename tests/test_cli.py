"""Prototype CLI (TASK 30f): lớp mỏng — kiểm validate-roe, dry-run không thực thi, từ chối held-out, kill switch,
lệnh run gọi đúng p7_run, report gọi đúng script. Không dựng lab, không gửi gói."""
import json
import os

import pytest

from reconf import cli


def _out(capsys):
    return json.loads(capsys.readouterr().out)


def test_validate_roe_ok(capsys):
    assert cli.main(["validate-roe", "--variant", "t01-s1"]) == 0
    d = _out(capsys)
    assert d["ok"] and d["roe"]["allow_cidrs"]
    names = {c["check"] for c in d["checks"]}
    assert "ngoài ROE bị từ chối (8.8.8.8, example.com)" in names


def test_validate_roe_lib_root_without_roe_module(capsys, monkeypatch):
    """TASK 42: --lib-root ở commit pilot chưa có gateway/roe.py -> CLI dùng tệp của chính nó."""
    import sys
    import reconf.gateway as G
    monkeypatch.setitem(sys.modules, "reconf.gateway.roe", None)      # import qua gói -> ImportError
    monkeypatch.delattr(G, "roe", raising=False)
    assert cli.main(["validate-roe", "--variant", "t01-s1"]) == 0
    assert _out(capsys)["ok"]


@pytest.mark.parametrize("v", ["t05-s1", "t06-s2"])
def test_run_refuses_heldout(v, monkeypatch):
    monkeypatch.setattr(cli.subprocess, "call", lambda *a, **k: pytest.fail("không được gọi lab"))
    with pytest.raises(SystemExit, match="held-out"):
        cli.main(["run", "--variant", v, "--policy", "greedy_static", "--budget", "1000", "--dry-run"])


def test_dry_run_never_executes(capsys, monkeypatch):
    monkeypatch.setattr(cli.subprocess, "call", lambda *a, **k: pytest.fail("dry-run không được chạy p7_run"))
    assert cli.main(["run", "--variant", "t01-s1", "--policy", "greedy_static", "--budget", "1000", "--dry-run"]) == 0
    d = _out(capsys)
    assert d["n_allowed"] >= 1
    assert all(r["executed"] is None for r in d["initial_candidates"])
    assert any(r["decision"] == "budget_exceeded" for r in d["initial_candidates"])     # ngân sách cứng 1000
    assert "p7_run.py greedy_static t01:1 --B 1000" in d["would_run"].replace(os.sep, "/")


def test_fill_policy_needs_grid_budget():
    with pytest.raises(SystemExit, match="lưới"):
        cli.main(["run", "--variant", "t01-s1", "--policy", "greedy_static", "--budget", "1234", "--dry-run"])


def test_run_calls_p7_run(monkeypatch, capsys):
    seen = {}
    monkeypatch.setattr(cli.subprocess, "call", lambda argv, cwd=None: seen.update(argv=argv, cwd=cwd) or 0)
    assert cli.main(["run", "--variant", "t01-s1", "--policy", "greedy_static", "--budget", "2500"]) == 0
    assert [os.path.basename(seen["argv"][1])] + seen["argv"][2:] == ["p7_run.py", "greedy_static", "t01:1", "--B",
                                                                       "2500"]
    seen.clear()
    assert cli.main(["run", "--variant", "t01-s1", "--policy", "fixed_all"]) == 0        # tiền tố: B_max rồi cắt
    assert seen["argv"][2:] == ["fixed_all", "t01:1"]


def test_kill_switch_blocks_every_candidate(tmp_path, capsys, monkeypatch):
    bd = tmp_path / "build" / "t01-s1@full-20261214T000000"
    bd.mkdir(parents=True)
    root = ["--lib-root", str(tmp_path)]
    assert cli.main(root + ["kill", "--variant", "t01-s1"]) == 0
    assert _out(capsys)["active"] and (bd / "KILL").exists()
    monkeypatch.setattr(cli.subprocess, "call", lambda *a, **k: pytest.fail("không chạy"))
    assert cli.main(root + ["run", "--variant", "t01-s1", "--policy", "greedy_static", "--budget", "1000",
                            "--dry-run"]) == 0
    d = _out(capsys)
    assert d["kill_switch_active"] and d["n_allowed"] == 0
    assert {r["decision"] for r in d["initial_candidates"]} == {"kill_switch"}
    assert cli.main(root + ["kill", "--variant", "t01-s1", "--clear"]) == 0
    assert not _out(capsys)["active"] and not (bd / "KILL").exists()


def test_report_dispatches_existing_script(monkeypatch):
    seen = {}
    monkeypatch.setattr(cli.subprocess, "call", lambda argv, cwd=None: seen.update(argv=argv) or 0)
    assert cli.main(["report", "lineage", "--", "--round2", "X"]) == 0
    assert os.path.basename(seen["argv"][1]) == "kpi_lineage.py" and seen["argv"][2:] == ["--round2", "X"]
