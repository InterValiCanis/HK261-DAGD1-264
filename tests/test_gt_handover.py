"""Gói bàn giao GT v3 dev: đủ, khớp hash; GT held-out và gói niêm phong không bao giờ vào repo."""
import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import gt_dev_manifest as G  # noqa: E402

# GT đã dựng (mọi dạng) và gói niêm phong. Nguồn tuyến/tham số held-out công bố từ 658f279 KHÔNG phải GT đã dựng.
BUILT = re.compile(r"(^|/)(gt(_v3)?(_final|_relaxed)?\.json|gt_audit\.jsonl|raw_dumps\.json|apply_report\.json)(\.zst)?$")
KNOWN_SOURCES = {"gitea.yaml", "petclinic.yaml", "petstore3.yaml", "v3_params.yaml", "v3_sources.json"}


def tracked():
    r = subprocess.run(["git", "-C", ROOT, "-c", "core.quotepath=off", "ls-files"], capture_output=True, text=True, encoding="utf-8")
    if r.returncode:
        pytest.skip("không phải bản git")
    return r.stdout.splitlines()


def test_manifest_khop():
    with open(G.OUT, encoding="utf-8") as fh:
        m = json.load(fh)
    assert m["bien_the"] == G.DEV and len(G.DEV) == 8
    assert not G.problems(G.files(), m["tep"])
    for v in G.DEV:
        assert {f"{v}/run1/gt_v3_final.json", f"{v}/run1/audit.jsonl"} <= set(m["tep"])


def test_khong_gt_heldout_trong_repo():
    fs = tracked()
    assert not [f for f in fs if BUILT.search(f) and G.HELD.search(f)]
    assert not [f for f in fs if re.search(r"heldout_gt|gt_heldout|sealed|niem_phong", f, re.I)]
    assert not [f for f in fs if f.startswith("exports/gt_v3/") and G.HELD.search(f)]
    assert {os.path.basename(f) for f in fs if f.startswith("range/catalog/gt/heldout/")} <= KNOWN_SOURCES
    for f in fs:                                               # tên trung tính nhưng nội dung là GT held-out
        if BUILT.search(f) and f.endswith(".json") and os.path.exists(os.path.join(ROOT, f)):
            with open(os.path.join(ROOT, f), encoding="utf-8") as fh:
                d = json.load(fh)
            assert not (isinstance(d, dict) and G.HELD.search(str(d.get("variant", "")))), f


@pytest.mark.parametrize("p", [
    "exports/gt_v3/may-nha/t05-s1/run1/gt_v3_final.json", "exports/gt_v3/may-nha/t06-s2/run2/audit.jsonl", "exports/gt_v3/azure4/t05-s1/run1/proxy_access.log",
    "exports/gt_v3/azure4/n01-s1/run1/gt_v3.json", "exports/gt_v3/heldout/summary.json", "heldout_gt_v3_azure4_20261215.tar.zst",
    "exports/ev/heldout_gt_v3_x.zip", "exports/p4/t05-s1/gt.json", "exports/p4/t06-s1/gt_relaxed.json", "exports/p4/n01-s1/gt_audit.jsonl"])
def test_gitignore_chan_heldout(p):
    r = subprocess.run(["git", "-C", ROOT, "check-ignore", "-q", "--no-index", p])
    if r.returncode == 128:
        pytest.skip("không phải bản git")
    assert r.returncode == 0, p


def test_gitignore_khong_chan_dev():
    fs = [f"exports/gt_v3/may-nha/{p}" for p in G.files()]
    r = subprocess.run(["git", "-C", ROOT, "check-ignore", "--no-index", "--stdin"], input="\n".join(fs), capture_output=True, text=True)
    if r.returncode == 128:
        pytest.skip("không phải bản git")
    assert not r.stdout.strip()


def test_bat_duoc_vi_pham():
    ok = {"t01-s1/run1/gt_v3_final.json": {"sha256": "a", "bytes": 1}}
    assert not G.problems(ok, ok)
    assert G.problems({**ok, "t05-s1/run1/gt_v3_final.json": {"sha256": "b", "bytes": 1}}, ok)
    assert G.problems({"t01-s1/run1/gt_v3_final.json": {"sha256": "c", "bytes": 1}}, ok)
    assert G.problems({}, ok)
