import json, os, sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from reconf.schema import Action
from reconf.gateway.gateway import Gateway
from reconf.gateway.audit import AuditLog

def _action():
    return Action(name="http_probe", adapter="httpx", target="www.example.lab",
                  params={"resolver": "10.10.0.53", "network": "range_net"})

def _gateway(killfile):
    return Gateway(allow_domains=["example.lab"], allow_cidrs=["10.10.0.0/24"],
                   budget={"requests": 100}, killfile=str(killfile))

def test_kill_switch_blocks_execute(tmp_path):
    killfile = tmp_path / "KILL"
    calls = []
    runner = lambda a: calls.append(a) or ([], None, None)
    gw = _gateway(killfile)

    decision, _ = gw.execute(_action(), runner, dry_run=True)
    assert decision.allow and decision.reason == "ok"

    killfile.write_text("")
    decision, result = gw.execute(_action(), runner)
    assert not decision.allow
    assert decision.reason == "kill_switch"
    assert result is None
    assert calls == []

def _tamper_edit(lines):
    r = json.loads(lines[1]); r["target"] = "evil.example.com"
    lines[1] = json.dumps(r, sort_keys=True) + "\n"
    return lines

def _tamper_delete(lines):
    return lines[:1] + lines[2:]

def _tamper_insert(lines):
    return lines[:1] + [lines[2]] + lines[1:]

@pytest.mark.parametrize("tamper", [_tamper_edit, _tamper_delete, _tamper_insert],
                         ids=["edit", "delete", "insert"])
def test_audit_log_detects_tampering(tmp_path, tamper):
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(path))
    for i, tgt in enumerate(["example.lab", "www.example.lab", "admin.example.lab"]):
        audit.append({"i": i, "target": tgt, "allow": True})
    assert audit.verify() is True

    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    path.write_text("".join(tamper(lines)), encoding="utf-8")
    assert audit.verify() is False
