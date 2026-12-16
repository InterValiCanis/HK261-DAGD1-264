"""TASK 16b: topology doi chung am n01 (split: negative) - cau truc, cau hinh nginx sinh ra, khong lam doi hash khac."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from v2 import generate as gen  # noqa: E402
import p6_heldout_smoke as P6  # noqa: E402
import shard_jobs as SJ  # noqa: E402

# TASK 43 (16/12, SV duyet 12:58): Gitea da cai dat + du lieu mau -> manifest t05, t06 moi. Cu: t05 5424612268, t06 d9a5f37bf4
HELDOUT_HASH10 = {"t05": "31667ea21a", "t06": "69ccfeaa33"}          # da niem phong o RESULT 16 (a7f3559)


def test_n01_structure_is_negative_control():
    m = gen.resolve("n01", 1)
    ok, checks = P6.negative_struct(m)
    assert ok, checks
    assert m["negative"] is True
    assert {e["via"] for e in m["endpoints"]} == {"proxy", "proxy-default"}
    assert {e["fqdn"] for e in m["endpoints"]} == {"void.example.lab", m["proxy"]["ip"]}


@pytest.mark.parametrize("tid", sorted(HELDOUT_HASH10))
def test_heldout_seals_unchanged(tid):
    assert gen.manifest_hash(gen.resolve(tid, 1))[:10] == HELDOUT_HASH10[tid]


def test_dev_manifests_have_no_negative_flag():
    for t in ("t01", "t02", "t03", "t04"):
        assert "negative" not in gen.resolve(t, 1)


def test_n01_nginx_configs(tmp_path):
    out, m, _ = gen.build("n01", 1, out=str(tmp_path / "b"), certs=False, et_open=False, slot=7, mode="ceiling")
    void = open(os.path.join(out, "www", "void.conf"), encoding="utf-8").read()
    assert "server_tokens off;" in void and "location = / { try_files /index.html =404; }" in void
    assert f"return 404 '{gen.NEG_404}'" in void
    idx = open(os.path.join(out, "www", "void", "index.html"), encoding="utf-8").read()
    assert "<a " not in idx and "<script" not in idx and "<link" not in idx
    px = open(os.path.join(out, "proxy", "default.conf"), encoding="utf-8").read()
    default = px.split("server {")[1]
    assert "default_server" in default and "proxy_pass http://" in default and "root" not in default
    assert "ssl" not in px and "server_tokens off;" in px


def test_n01_never_queued():
    with pytest.raises(ValueError, match="held-out"):
        SJ.validate({"may-nha": [("n01", 1)]})
