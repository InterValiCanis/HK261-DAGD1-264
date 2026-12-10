"""OE-02: worker (va moi container lab) KHONG ghi/xoa duoc file neo AuditLog.

Co che: AuditLog (src/reconf/gateway/audit.py) ghi chuoi bam o exports/p4/<v>/lib_audit.jsonl; sau run, TIEN TRINH
HOST (p4_run, ngoai Docker) ghi them dau chuoi vao anchors/audit_anchors.jsonl (append-only theo quy uoc). Worker
chay TRONG container attacker; mount duy nhat ghi duoc cua no la build/<v>/attack -> /o. Test:
  (1) tinh: bat moi lenh docker run cua Lab (attacker, sink, health, sniffer), Nuclei, oracle GT va volume compose:
      khong mount nao chua anchors/ hay exports/; scripts/ luon :ro; moi mount rw nam duoi build/.
  (2) dong (can Docker): container voi DUNG mount cua attacker khong ghi duoc /w (EROFS), khong thay file neo.
"""
import os
import shutil
import subprocess
import sys
import types

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from reconf.lib import runner as RN  # noqa: E402

ANCHORS = os.path.normcase(os.path.abspath(os.path.join(ROOT, "anchors")))
EXPORTS = os.path.normcase(os.path.abspath(os.path.join(ROOT, "exports")))


def _mounts(cmd):
    """-v SRC:DST[:MODE] -> [(src tuyet doi, dst, mode)]; SRC co the la duong dan Windows (D:\\x hoac D:/x)."""
    out = []
    for i, a in enumerate(cmd):
        if a != "-v":
            continue
        spec = cmd[i + 1]
        drive = spec[:2] if len(spec) > 2 and spec[1] == ":" and spec[2] in "\\/" else ""
        src, dst, *mode = spec[len(drive):].split(":")
        out.append((os.path.normcase(os.path.abspath(drive + src)), dst, mode[0] if mode else "rw"))
    return out


def _check(mounts, build_root):
    build_root = os.path.normcase(os.path.abspath(build_root))
    for src, dst, mode in mounts:
        assert not src.startswith(ANCHORS) and not ANCHORS.startswith(src + os.sep), (src, dst)
        assert not src.startswith(EXPORTS), (src, dst)                     # chuoi audit P4 nam trong exports/
        if src.endswith(os.sep + "scripts"):
            assert mode == "ro", (src, mode)
        if mode != "ro":
            assert src.startswith(build_root), (src, dst, mode)            # rw chi duoi build/


@pytest.fixture
def manifest():
    from v2 import generate as g
    return g.resolve("t01", 1)


def test_lab_and_nuclei_mounts_never_expose_anchor(monkeypatch, tmp_path, manifest):
    cmds = []
    monkeypatch.setattr(RN, "sh", lambda c, check=True, **k: cmds.append(c) or
                        types.SimpleNamespace(stdout="", stderr="", returncode=0))
    monkeypatch.setattr(RN.time, "sleep", lambda s: None)
    monkeypatch.setattr(RN.Lab, "_barrier", lambda self, timeout=30: True)
    build = tmp_path / "build" / "t01-s1"
    lab = RN.Lab(ROOT, str(build), manifest, str(build / "attack"))
    with lab:
        pass
    from reconf.lib import resources as RS
    monkeypatch.setattr(RN.NG, "verify_templates", lambda d, a: [])
    lab.nuclei({"url": "http://a.example.lab", "group": "tech", "rate": 40},
               types.SimpleNamespace(resolved=lambda: {}), "a1")
    runs = [c for c in cmds if c[:2] == ["docker", "run"]]
    assert len(runs) >= 5                                                    # sink, health, attacker, sniffer, nuclei
    for c in runs:
        ms = _mounts(c)
        nuc = RN.NUCLEI_IMAGE in c
        for src, dst, mode in ms:
            if nuc:                                                          # Nuclei: template + hosts, deu :ro
                assert mode == "ro" and not src.startswith(ANCHORS) and not src.startswith(EXPORTS), (src, mode)
        if not nuc:
            _check(ms, tmp_path / "build")
    att = next(c for c in runs if RN.ATTACKER in c)
    assert {(d, m) for _, d, m in _mounts(att)} == {("/w", "ro"), ("/o", "rw")}
    assert RS.NUCLEI_ALLOW_DIR                                               # nguon template nam ngoai repo (D:)


def test_oracle_container_mounts(monkeypatch, tmp_path, manifest):
    import gt_oracle
    cmds = []
    monkeypatch.setattr(gt_oracle, "sh", lambda c, check=True: cmds.append(c) or
                        types.SimpleNamespace(stdout="", stderr="", returncode=0))
    build = tmp_path / "build" / "t01-s1"
    with gt_oracle.Oracle(str(build), manifest):
        pass
    run = next(c for c in cmds if c[:2] == ["docker", "run"])
    _check(_mounts(run), tmp_path / "build")


def test_compose_volumes_are_relative_to_build_dir(tmp_path):
    from v2 import generate as g
    out, m, _ = g.build("t01", 1, out=str(tmp_path / "build" / "t01-s1"), certs=False)
    doc = yaml.safe_load(open(os.path.join(out, "docker-compose.yml"), encoding="utf-8"))
    for name, svc in doc["services"].items():
        for v in svc.get("volumes") or []:
            src = v.split(":")[0] if isinstance(v, str) else v.get("source")
            assert not src.startswith("/var/run"), (name, v)                  # khong mount docker socket
            full = os.path.normcase(os.path.abspath(os.path.join(out, src)))
            assert full.startswith(os.path.normcase(os.path.abspath(out))), (name, v)
            assert "anchors" not in full and not full.startswith(EXPORTS), (name, v)


def test_anchor_file_is_written_only_by_host_code():
    """Chi ma chay tren HOST goi AuditLog.anchor(): p4_run (sau run) va baselines/runner (GD1). Worker/oracle worker
    (chay trong container) khong import AuditLog va khong biet duong dan neo."""
    for w in ("attack_worker.py", "gt_oracle_worker.py", "labhttp.py", "bridge_sniffer.py"):
        s = open(os.path.join(ROOT, "scripts", w), encoding="utf-8").read()
        assert "audit_anchors" not in s and "AuditLog" not in s and "anchors" not in s, w


def _docker_ok():
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except Exception:  # noqa: BLE001
        return False


@pytest.mark.docker
@pytest.mark.skipif(not shutil.which("docker") or not _docker_ok(), reason="can Docker")
def test_container_with_attacker_mounts_cannot_touch_anchor(tmp_path):
    work = tmp_path / "attack"
    work.mkdir()
    code = ("import os,sys\n"
            "try:\n open('/w/x','w'); print('W_WRITABLE')\n"
            "except OSError as e: print('W_RO', e.errno)\n"
            "hits=[os.path.join(d,f) for d,_,fs in os.walk('/') if not d.startswith(('/proc','/sys'))"
            " for f in fs if f=='audit_anchors.jsonl']\n"
            "print('ANCHOR_HITS', len(hits))\n"
            "open('/o/ok','w').write('1'); print('O_RW')\n")
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", os.path.join(ROOT, "scripts") + ":/w:ro",
                        "-v", str(work) + ":/o", RN.PYIMG, "python", "-c", code],
                       capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stderr[-500:]
    assert "W_RO 30" in r.stdout                                             # EROFS
    assert "ANCHOR_HITS 0" in r.stdout and "O_RW" in r.stdout
    assert (work / "ok").exists()
