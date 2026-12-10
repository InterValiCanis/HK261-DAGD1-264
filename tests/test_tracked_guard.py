"""Bao ve conftest: test khong duoc ghi de file duoc git theo doi (cay git ban -> calibrate.py tu choi chay)."""
import subprocess

import conftest as CF


def test_dirty_detects_new_change_to_tracked_file(tmp_path):
    run = lambda *a: subprocess.run(["git", "-C", str(tmp_path), *a], capture_output=True, check=True)  # noqa: E731
    run("init", "-q")
    run("config", "user.email", "t@example.invalid")
    run("config", "user.name", "t")
    (tmp_path / "a.json").write_text("{}\n")
    (tmp_path / "b.json").write_text("{}\n")
    run("add", ".")
    run("commit", "-q", "-m", "x")
    before = CF._dirty(str(tmp_path))
    assert before == {}
    (tmp_path / "a.json").write_text('{"x": 1}\n')
    (tmp_path / "untracked.json").write_text("{}\n")          # file khong theo doi: khong tinh
    after = CF._dirty(str(tmp_path))
    assert list(after) == ["a.json"]
    changed = [p for p, h in after.items() if before.get(p, "-") != h]
    assert changed == ["a.json"]
