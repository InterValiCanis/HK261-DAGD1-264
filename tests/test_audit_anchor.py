import json

from reconf.gateway.audit import AuditLog, _hash_entry, GENESIS


def _fill(audit, n=3):
    for i in range(n):
        audit.append({"i": i, "target": f"h{i}.example.lab", "allow": True})


def test_anchor_matches_after_run(tmp_path):
    audit = AuditLog(str(tmp_path / "run_audit.jsonl"), anchor_path=str(tmp_path / "anchors" / "a.jsonl"))
    _fill(audit)
    rec = audit.anchor("run1")
    assert rec["head"] == audit.head() and rec["n_entries"] == 3
    assert audit.verify_with_anchor()


def test_rewritten_whole_chain_detected_by_anchor(tmp_path):
    path = tmp_path / "run_audit.jsonl"
    audit = AuditLog(str(path), anchor_path=str(tmp_path / "a.jsonl"))
    _fill(audit)
    audit.anchor("run1")
    # ke tan cong ghi lai TOAN BO chuoi voi hash hop le -> verify() van True
    prev, lines = GENESIS, []
    for i in range(3):
        payload = {"i": i, "target": "evil.com" if i == 1 else f"h{i}.example.lab", "allow": True}
        h = _hash_entry(prev, payload)
        lines.append(json.dumps({**payload, "prev_hash": prev, "entry_hash": h}, sort_keys=True))
        prev = h
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert audit.verify() is True
    assert audit.verify_with_anchor() is False


def test_truncation_and_deletion_detected_by_anchor(tmp_path):
    path = tmp_path / "run_audit.jsonl"
    audit = AuditLog(str(path), anchor_path=str(tmp_path / "a.jsonl"))
    _fill(audit)
    audit.anchor("run1")
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    path.write_text("".join(lines[:2]), encoding="utf-8")     # cat duoi: chuoi con hop le
    assert audit.verify() and not audit.verify_with_anchor()
    path.unlink()
    assert not audit.verify_with_anchor()


def test_latest_anchor_wins_and_missing_anchor_fails(tmp_path):
    audit = AuditLog(str(tmp_path / "x_audit.jsonl"), anchor_path=str(tmp_path / "a.jsonl"))
    assert audit.verify_with_anchor() is False                # chua neo
    _fill(audit, 1); audit.anchor("r")
    _fill(audit, 1); audit.anchor("r")
    assert audit.verify_with_anchor()


def test_empty_run_anchor(tmp_path):
    audit = AuditLog(str(tmp_path / "empty_audit.jsonl"), anchor_path=str(tmp_path / "a.jsonl"))
    rec = audit.anchor("empty")
    assert rec["head"] == GENESIS and rec["n_entries"] == 0 and audit.verify_with_anchor()
