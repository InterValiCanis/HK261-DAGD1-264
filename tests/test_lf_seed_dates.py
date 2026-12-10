"""E: hash khong phu thuoc xuong dong (CRLF va LF cung hash), worker bo \\r cuoi dong.
D: ngay seed WordPress CO DINH - dung 2 lan voi dong ho khac nhau -> cung script/moi truong seed (cung tap route)."""
import os
import sys
import time

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

from reconf.actions import nuclei_guard as NG  # noqa: E402
from reconf.lib import resources as RS  # noqa: E402
from v2 import generate as gen  # noqa: E402
import attack_worker as AW  # noqa: E402


def test_crlf_and_lf_same_hash(tmp_path):
    a, b = tmp_path / "lf.yaml", tmp_path / "crlf.yaml"
    a.write_bytes(b"id: x\ninfo:\n  name: y\n")
    b.write_bytes(b"id: x\r\ninfo:\r\n  name: y\r\n")
    assert RS._sha_file(str(a)) == RS._sha_file(str(b)) == NG.sha256_lf(str(a)) == NG.sha256_lf(str(b))
    d = tmp_path / "t"
    d.mkdir()
    (d / "x.yaml").write_bytes(b.read_bytes())
    assert NG.verify_templates(str(d), {"x.yaml": RS._sha_file(str(a))}) == ["x.yaml"]   # ban CRLF qua kiem LF


def test_wordlist_lines_strip_cr(tmp_path, monkeypatch):
    src = tmp_path / "Discovery"
    src.mkdir()
    (src / "w.txt").write_bytes(b"admin\r\nlogin\r\n#c\r\n")
    monkeypatch.setattr(RS, "SECLISTS", str(tmp_path))
    monkeypatch.setitem(RS.WORDLISTS, "t_cr", ("Discovery/w.txt", 10, "path"))
    _, lines = RS.cut("t_cr")
    assert lines == ["/admin", "/login"]


def test_worker_never_sends_trailing_cr(monkeypatch):
    sent = []
    monkeypatch.setattr(AW, "fetch", lambda s, c, p, path, h=None, **kw: sent.append(path) or {"status": 404})
    m = AW.Meter(5, None)
    AW._get(m, {"scheme": "http", "connect": "127.0.0.1", "port": 80, "path": "/admin\r", "host": "x"})
    assert sent == ["/admin"]


def test_manifests_written_lf():
    for f in ("wordlists.json", "nuclei_allowlist.json"):
        assert b"\r\n" not in open(os.path.join(ROOT, "exports", "p4", f), "rb").read()


def _seed_bits(out):
    with open(os.path.join(out, "docker-compose.yml"), encoding="utf-8") as fh:
        svcs = yaml.safe_load(fh)["services"]
    env = {k: {e: x for e, x in v["environment"].items() if "PASSWORD" not in e and not e.endswith("_PW")}
           for k, v in svcs.items() if v.get("entrypoint") == ["sh", "/seed.sh"]}       # mat khau: ngau nhien moi build
    scripts = {f: open(os.path.join(out, "seed", f), encoding="utf-8").read() for f in os.listdir(os.path.join(out, "seed"))}
    return env, scripts


def test_wp_seed_dates_fixed_regardless_of_clock(tmp_path, monkeypatch):
    real = time.time
    outs = []
    for i, shift in enumerate((0, 400 * 86400)):              # dong ho lech > 1 nam
        monkeypatch.setattr(time, "time", lambda s=shift: real() + s)
        out, _, _ = gen.build("t02", 1, out=str(tmp_path / f"b{i}"), certs=False, et_open=False, mode="ceiling")
        outs.append(_seed_bits(out))
    (e1, s1), (e2, s2) = outs
    assert e1 == e2 and s1 == s2 and e1
    for env in e1.values():
        assert env["SEED_POST_DATE"] == gen.WP_SEED_POST_DATE
    assert all('--post_date="$SEED_POST_DATE"' in s for s in s1.values())
