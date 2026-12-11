"""Su co 11/12 (exports/gt_v3/incident_round0_logs.md): lab dung GT v3 ghi de build/<v> chua log tho vong 0.
gen.build KHONG BAO GIO de len thu muc giu log run khac; moi che do/luot dung thu muc rieng."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from v2 import generate as gen  # noqa: E402


def test_build_refuses_dir_with_finalized_run(tmp_path, monkeypatch):
    monkeypatch.setattr(gen, "BUILD", str(tmp_path))
    monkeypatch.delenv("RECON_RUN_TAG", raising=False)
    sealed = tmp_path / "t01-s1"
    (sealed / "logs" / "proxy").mkdir(parents=True)
    (sealed / "logs" / "proxy" / "access.log.zst").write_bytes(b"x")
    with pytest.raises(gen.BuildDirInUse):
        gen.build("t01", 1, certs=False)
    assert (sealed / "logs" / "proxy" / "access.log.zst").read_bytes() == b"x"          # khong bi xoa
    (sealed / "logs" / "proxy" / "access.log.zst").unlink()
    (sealed / "run_manifest.json").write_text("{}")
    with pytest.raises(gen.BuildDirInUse):
        gen.build("t01", 1, certs=False)
    out, _, _ = gen.build("t01", 1, certs=False, run_tag="gt3-run1")                     # thu muc rieng: duoc
    assert out.replace("\\", "/").endswith("t01-s1@gt3-run1") and (sealed / "run_manifest.json").exists()
    monkeypatch.setenv("RECON_RUN_TAG", "r2")
    assert gen.build_dir_for("t01", 1).replace("\\", "/").endswith("t01-s1@r2")


def test_unsealed_dir_still_rebuilt(tmp_path, monkeypatch):
    monkeypatch.setattr(gen, "BUILD", str(tmp_path))
    monkeypatch.delenv("RECON_RUN_TAG", raising=False)
    (tmp_path / "t01-s1" / "logs").mkdir(parents=True)
    (tmp_path / "t01-s1" / "logs" / "partial.log").write_text("dang do")                  # run chua chot (khong .zst)
    out, _, _ = gen.build("t01", 1, certs=False)
    assert not os.path.exists(os.path.join(out, "logs", "partial.log"))


def test_runners_use_own_build_dirs():
    gt = open(os.path.join(ROOT, "scripts", "gt_v3_build.py"), encoding="utf-8").read()
    assert 'run_tag="gt3-"' in gt
    p4 = open(os.path.join(ROOT, "scripts", "p4_run.py"), encoding="utf-8").read()
    assert "run_tag=tag" in p4 and 'f"{mode}-' in p4
