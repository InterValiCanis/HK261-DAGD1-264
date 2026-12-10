"""Quyen so huu file tren Linux: container ghi bind mount -> may chu ghi de / xoa (loi PermissionError tren 2 VM,
gt_oracle.py:71 res_1.json). Mot cach cho moi cho: --user uid:gid (container khong dac quyen), reclaim (chown) cho
container bat buoc root, ghi de qua os.replace, xoa cay qua safe_rmtree."""
import os
import stat
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

from reconf.lib import hostenv as HE  # noqa: E402

posix_only = pytest.mark.skipif(os.name != "posix" or (hasattr(os, "getuid") and os.getuid() == 0),
                                reason="can POSIX, user thuong (quyen file/thu muc)")


def test_user_args_and_reclaim_command(monkeypatch, tmp_path):
    monkeypatch.setattr(HE, "host_ids", lambda: (1001, 1002))
    assert HE.user_args() == ["--user", "1001:1002"]
    calls = []

    class R:
        returncode = 0
        stderr = ""
    assert HE.reclaim(str(tmp_path), image="img", run=lambda a: calls.append(a) or R()) is True
    assert calls[0][:3] == ["docker", "run", "--rm"] and calls[0][-4:] == ["chown", "-R", "1001:1002", "/d"]
    monkeypatch.setattr(HE, "host_ids", lambda: None)              # Windows / root: khong doi hanh vi
    assert HE.user_args() == [] and HE.reclaim(str(tmp_path), image="img", run=lambda a: 1 / 0) is False


def test_oracle_and_lab_containers_run_as_host_user(monkeypatch, tmp_path):
    import gt_oracle as GO
    monkeypatch.setattr(HE, "host_ids", lambda: (1001, 1002))
    cmds = []
    monkeypatch.setattr(GO, "sh", lambda a, check=True: cmds.append(a))

    class M(dict):
        pass
    o = GO.Oracle.__new__(GO.Oracle)
    o.odir, o.m = str(tmp_path), {"dns": {"ip": "10.10.0.53"}}
    o.slot = type("S", (), {"net": "range_net", "backend": "range_backend"})()
    o.__enter__()
    run = next(c for c in cmds if c[:2] == ["docker", "run"])
    assert "--user" in run and run[run.index("--user") + 1] == "1001:1002"
    src = open(os.path.join(ROOT, "src", "reconf", "lib", "runner.py"), encoding="utf-8").read()
    # attacker / sink / health chay bang user may chu; sniffer (NET_RAW) KHONG
    for name in ("SINK", "HEALTH", "ATTACKER"):
        i = src.index(f'"--name", {name},')
        assert "HE.user_args()" in src[i:i + 300], name
    j = src.index('"--name", SNIFFER,')
    assert "HE.user_args()" not in src[j:j + 200]


@posix_only
def test_replace_file_overwrites_file_we_cannot_write(tmp_path):
    p = tmp_path / "res_1.json"
    p.write_text("{}")
    os.chmod(p, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)       # nhu file do uid khac (root) tao: khong ghi duoc
    with pytest.raises(PermissionError):
        open(p, "w")
    HE.replace_file(str(p), '{"rut_gon": 1}')                       # chi can quyen ghi THU MUC
    assert p.read_text() == '{"rut_gon": 1}'


@posix_only
def test_safe_rmtree_reclaims_then_removes(tmp_path):
    d = tmp_path / "build" / "zeek" / "logs"
    d.mkdir(parents=True)
    (d / "conn.log").write_text("x")
    os.chmod(d, stat.S_IRUSR | stat.S_IXUSR)                       # thu muc con "cua root": khong xoa duoc file ben trong
    called = []

    def fake_reclaim(path):
        called.append(path)
        os.chmod(d, stat.S_IRWXU)                                    # chown that -> may chu lai co quyen
    HE.safe_rmtree(str(tmp_path / "build"), reclaim_fn=fake_reclaim)
    assert called == [str(tmp_path / "build")] and not (tmp_path / "build").exists()


def test_safe_rmtree_plain_and_missing(tmp_path):
    (tmp_path / "a").mkdir()
    HE.safe_rmtree(str(tmp_path / "a"), reclaim_fn=lambda p: 1 / 0)   # khong loi -> khong reclaim
    HE.safe_rmtree(str(tmp_path / "khong_co"))
    assert not (tmp_path / "a").exists()
