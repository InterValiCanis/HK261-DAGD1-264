"""P6: template held-out t05/t06 (split: heldout) + chot chan bien the dev KHONG doi (hash manifest ghim)."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

from v2 import generate as gen  # noqa: E402

# hash manifest dev da dung o vong 0/1 (GT, hieu chuan): them held-out KHONG duoc lam doi
DEV_HASH10 = {("t01", 1): "ee641b7091", ("t02", 1): "c3db1d4d9d", ("t03", 1): "0159ffc47b", ("t04", 1): "b4579a50fd",
              ("t01", 2): "4ef4d8bede", ("t02", 2): "4974c6c31c", ("t03", 2): "e849b8e6f1", ("t04", 2): "0b90b8162c"}


@pytest.mark.parametrize("pair", sorted(DEV_HASH10))
def test_dev_manifests_unchanged_by_heldout_support(pair):
    assert gen.manifest_hash(gen.resolve(*pair))[:10] == DEV_HASH10[pair]


@pytest.mark.parametrize("tid", ["t05", "t06"])
def test_heldout_templates_resolve_with_ev7(tid):
    for s in (1, 2):
        m = gen.resolve(tid, s)
        assert gen.ev7(m) and m["template"] == tid
    assert gen.position_vector(gen.resolve(tid, 1)) != gen.position_vector(gen.resolve(tid, 2))


def test_dev_template_still_rejects_heldout_apps():
    tpl = gen.load_yaml(os.path.join(gen.TEMPLATES, "t01.yaml"))
    tpl["hosts"][0] = dict(tpl["hosts"][0], app="gitea")
    with pytest.raises(ValueError, match="khong thuoc tap DEV"):
        gen._resolve_once(tpl, 1, 0)
    assert "gitea" not in gen.dev_set()[0] and "gitea" in gen.allowed_apps({"split": "heldout"})
