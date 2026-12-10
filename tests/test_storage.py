"""Chinh sach luu tru (P4 can thiep muc 0) + ghi nguyen tu (muc 1)."""
import json
import os

import pytest

from reconf.lib import storage as ST

HERE = os.path.dirname(os.path.abspath(__file__))


class _Boom:
    pass


def test_atomic_write_keeps_old_file_on_failure(tmp_path):
    p = tmp_path / "v.json"
    ST.write_json_atomic(str(p), [{"a": 1}])
    with pytest.raises(TypeError):
        ST.write_json_atomic(str(p), [{"a": _Boom()}], default=None)
    assert json.loads(p.read_text(encoding="utf-8")) == [{"a": 1}]      # khong bi cat rong (su co variants.json)
    ST.write_json_atomic(str(p), {"b": 2})
    assert json.loads(p.read_text(encoding="utf-8")) == {"b": 2}


def test_atomic_text(tmp_path):
    p = tmp_path / "s.md"
    ST.write_text_atomic(str(p), "x\ny\n")
    assert p.read_text(encoding="utf-8") == "x\ny\n"


def test_check_drive():
    assert ST.check_drive("/home/u/build/x", None) is None          # Linux: khong ap
    if os.name != "nt":
        return
    assert ST.check_drive(r"D:\x\y", "D:") == "D:"
    with pytest.raises(RuntimeError):
        ST.check_drive(r"C:\Users\x", "D:")


def _fake_run(root):
    for rel, txt in {"logs/proxy/access.log": "a\n" * 500, "zeek/logs/http.log": "#fields\tts\n1\n",
                     "suricata/logs/eve.json": '{"x":1}\n' * 300, "suricata/rules/all.rules": "alert x\n",
                     "attack/bridge_events.log": "S 10.10.0.5 80 1\nS 10.10.0.5 443 2\nH 10.10.0.5 80\nM 1\n",
                     "gt.json": "{}"}.items():
        p = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w", encoding="utf-8", newline="").write(txt)


def test_finalize_run_policy(tmp_path):
    drive = os.path.splitdrive(str(tmp_path))[0] or None
    root = str(tmp_path / "run")
    _fake_run(root)
    r = ST.finalize_run(root, drive=drive)
    man = json.load(open(os.path.join(root, ST.MANIFEST), encoding="utf-8"))
    # (a) su kien sniffer -> chi giu dem + sha256
    assert not os.path.exists(os.path.join(root, "attack", "bridge_events.log"))
    assert man["sniffer"]["counts"] == {"H": 1, "M": 1, "S": 2} and len(man["sniffer"]["sha256"]) == 64
    # (b) log nen zstd, doc lai trong suot
    for rel in ("logs/proxy/access.log", "zeek/logs/http.log", "suricata/logs/eve.json"):
        assert rel + ".zst" in man["files"] and rel in man["compressed"]
        assert not os.path.exists(os.path.join(root, *rel.split("/")))
    assert ST.read_text(os.path.join(root, "logs", "proxy", "access.log")) == "a\n" * 500
    assert "suricata/rules/all.rules" in man["files"]                    # khong phai log -> khong nen
    # (d) manifest: hash/kich thuoc/mtime tung file
    for v in man["files"].values():
        assert len(v["sha256"]) == 64 and v["bytes"] >= 0 and v["mtime"]
    assert r["bytes_after"] == man["bytes_after"]
    # idempotent
    r2 = ST.finalize_run(root, drive=drive)
    assert r2["compressed"] == r["compressed"] and r2["n_files"] == r["n_files"]


@pytest.mark.skipif(os.name != "nt", reason="chinh sach (c) o D: chi ap tren Windows")
def test_run_outputs_on_d_drive():
    """(c) build/ (output run) cua repo nam tren D:."""
    root = os.path.dirname(HERE)
    assert os.path.splitdrive(root)[0].upper() == "D:"
