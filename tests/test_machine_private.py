"""Du lieu RIENG cua may (ket qua canary, neo AuditLog) KHONG ghi vao file git theo doi; dong goi vao results/*.
Tai hien: sau bootstrap tren VM, canary_check ghi exports/p4/diag/canary_check.* va moi run noi them
anchors/audit_anchors.jsonl -> cay git ban -> calibrate.py tu choi chay."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]

from reconf.gateway.audit import AuditLog  # noqa: E402
from reconf.lib import hostenv as HE  # noqa: E402

MID = "pytest-tmp-machine"


def _porcelain():
    return subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no"], capture_output=True,
                          text=True).stdout


def _ignored(path):
    return subprocess.run(["git", "-C", ROOT, "check-ignore", "-q", path]).returncode == 0


def test_anchor_written_to_machine_file_and_found_in_both_places(tmp_path):
    legacy = tmp_path / "anchors" / "audit_anchors.jsonl"
    mine = tmp_path / "anchors" / "may-x.jsonl"
    old = AuditLog(str(tmp_path / "old_audit.jsonl"), anchor_path=str(legacy))    # run cu: neo o file cu
    old.append({"a": 1})
    old.anchor("cu")
    a = AuditLog(str(tmp_path / "old_audit.jsonl"), anchor_path=str(mine), read_anchor_paths=[str(legacy)])
    assert a.verify_with_anchor()                                              # tim thay neo o file cu
    new = AuditLog(str(tmp_path / "lib_audit.jsonl"), anchor_path=str(mine), read_anchor_paths=[str(legacy)])
    new.append({"b": 2})
    new.anchor("moi")
    assert mine.exists() and "moi" in mine.read_text() and "moi" not in legacy.read_text()
    assert new.verify_with_anchor()
    new.append({"c": 3})                                                       # sua sau khi neo -> phat hien
    assert not new.verify_with_anchor()


def test_canary_writes_machine_dir_tracked_only_with_write_reports(monkeypatch):
    import canary_check as CC
    monkeypatch.setenv("RECON_MACHINE_ID", MID)
    b = CC.output_bases({})
    assert b == [os.path.join(ROOT, "exports", "machine", MID, "canary_check")]
    b2 = CC.output_bases({"WRITE_REPORTS": "1"})
    assert b2[1] == os.path.join(ROOT, "exports", "p4", "diag", "canary_check")


def test_private_files_ignored_and_porcelain_unchanged(monkeypatch, tmp_path):
    """Canary + mot run gia (neo) tren cay that -> git status --porcelain --untracked-files=no KHONG doi."""
    import canary_check as CC
    monkeypatch.setenv("RECON_MACHINE_ID", MID)
    before = _porcelain()
    written = []
    try:
        for base in CC.output_bases({}):
            os.makedirs(os.path.dirname(base), exist_ok=True)
            for ext in (".json", ".md"):
                open(base + ext, "w", encoding="utf-8").write("{}")
                written.append(base + ext)
        ap = HE.anchor_path(MID)
        audit = AuditLog(str(tmp_path / "lib_audit.jsonl"), anchor_path=ap, read_anchor_paths=HE.anchor_read_paths())
        audit.append({"x": 1})
        audit.anchor("pytest")
        written.append(ap)
        assert audit.verify_with_anchor()                                      # neo doc lai duoc
        assert all(_ignored(p) for p in written)
        assert _porcelain() == before
    finally:
        for p in written:
            if os.path.exists(p):
                os.remove(p)
        d = HE.machine_dir(MID)
        if os.path.isdir(d) and not os.listdir(d):
            os.rmdir(d)


def test_machine_private_packaged(tmp_path):
    import calibrate as CA
    root = tmp_path / "repo"
    (root / "anchors").mkdir(parents=True)
    (root / "anchors" / "azure.jsonl").write_text('{"run_id": "x"}\n')
    md = root / "exports" / "machine" / "azure"
    md.mkdir(parents=True)
    (md / "canary_check.json").write_text(json.dumps({"ok": True}))
    (md / "canary_check.md").write_text("# canary\n")
    d = tmp_path / "pkg"
    d.mkdir()
    CA.copy_machine_private("azure", str(d), root=str(root))
    assert sorted(os.listdir(d)) == ["anchors.jsonl", "canary_check.json", "canary_check.md"]


def test_runner_paths_use_machine_anchor():
    src = open(os.path.join(ROOT, "scripts", "p4_run.py"), encoding="utf-8").read()
    assert "ANCHORS = HE.anchor_path()" in src and "read_anchor_paths=HE.anchor_read_paths()" in src
