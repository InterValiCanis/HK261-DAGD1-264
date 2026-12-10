"""An toan Nuclei: -ni o MOI lenh, allowlist template ghim sha256 (template ngoai allowlist / lech hash bi tu choi
truoc khi docker chay), run_manifest ghi hash allowlist."""
import glob
import hashlib
import json
import os
import re
import sys
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts"), os.path.join(ROOT, "range", "gen")]

from reconf.actions import nuclei as AN  # noqa: E402
from reconf.actions import nuclei_guard as NG  # noqa: E402
from reconf.lib import resources as RS, runner as RN  # noqa: E402

OK = "id: ok\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/admin']\n"


def _sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def _tdir(tmp_path, files):
    d = tmp_path / "tpl"
    d.mkdir()
    for n, body in files.items():
        (d / n).write_bytes(body.encode())
    return d


def _allow(tmp_path, files):
    p = tmp_path / "allow.json"
    p.write_text(json.dumps({"templates": {n: _sha(b) for n, b in files.items()}}))
    return str(p)


# ------------------------------------------------------------------ -ni
def test_guard_requires_ni_and_forbids_interactsh_server():
    base = ["docker", "run", "img", "-u", "http://a.example.lab", "-t", "/templates/", "-dr"]
    with pytest.raises(NG.NucleiSafetyError):
        NG.assert_nuclei_safe(base)
    assert NG.assert_nuclei_safe(base + ["-ni"])
    assert NG.assert_nuclei_safe(base + ["-no-interactsh"])
    for bad in (["-iserver", "oast.fun"], ["-interactsh-server=x"], ["-itoken", "t"]):
        with pytest.raises(NG.NucleiSafetyError):
            NG.assert_nuclei_safe(base + ["-ni"] + bad)


def test_baseline_adapter_command_has_ni(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(AN, "run_tool", lambda cmd, t, input=None: seen.append(cmd) or ("", 1, "ok"))
    files = {"ok.yaml": OK}
    AN._run_nuclei("http://a.example.lab", str(_tdir(tmp_path, files)), "10.10.0.53", "range_net", 5,
                   allowlist=_allow(tmp_path, files))
    assert len(seen) == 1 and "-ni" in seen[0] and "-dr" in seen[0]


class _State:
    def resolved(self):
        return {"a.example.lab": {"ips": ["10.10.0.5"]}}


def _lab(tmp_path):
    lab = RN.Lab.__new__(RN.Lab)
    lab.work = str(tmp_path)
    return lab


def _fake_allow_dir(monkeypatch, tmp_path, group_files):
    """NUCLEI_ALLOW_DIR gia + allowlist gia {group: {file: body}} (khong dung D:/lab-cache)."""
    root = tmp_path / "allow"
    items = {}
    for g, files in group_files.items():
        (root / g).mkdir(parents=True)
        for n, b in files.items():
            (root / g / n).write_bytes(b.encode())
        items[g] = {"items": [{"id": n[:-5], "sha256": _sha(b), "requests": 1} for n, b in files.items()]}
    monkeypatch.setattr(RS, "NUCLEI_ALLOW_DIR", str(root))
    monkeypatch.setattr(RS, "_NA", {"groups": items})
    return root


def test_library_runner_command_has_ni(monkeypatch, tmp_path):
    _fake_allow_dir(monkeypatch, tmp_path, {"tech": {"ok.yaml": OK}})
    seen = []
    monkeypatch.setattr(RN, "sh", lambda cmd, check=True, **kw: seen.append(cmd) or
                        types.SimpleNamespace(stdout="", stderr="", returncode=0))
    _lab(tmp_path).nuclei({"url": "http://a.example.lab", "group": "tech", "rate": 40}, _State(), "a1")
    assert len(seen) == 1 and "-ni" in seen[0] and "-dr" in seen[0]


def test_grafana_fixture_command_has_ni(monkeypatch, tmp_path):
    import p4_grafana_fixture as GF
    _fake_allow_dir(monkeypatch, tmp_path, {"tech": {"ok.yaml": OK}})
    seen = []
    monkeypatch.setattr(GF, "sh", lambda cmd, **kw: seen.append(cmd) or
                        types.SimpleNamespace(stdout="", stderr="", returncode=0))
    GF.nuclei("http://10.99.0.10:3000", str(tmp_path / "allow" / "tech"))
    assert len(seen) == 1 and "-ni" in seen[0]


def test_every_nuclei_command_site_goes_through_guard():
    """Moi file .py dung NUCLEI_IMAGE trong lenh docker run phai goi assert_nuclei_safe (khong co duong vong)."""
    sites = []
    for p in glob.glob(os.path.join(ROOT, "**", "*.py"), recursive=True):
        if os.sep + "tests" + os.sep in p or "node_modules" in p or os.sep + "build" + os.sep in p:
            continue
        try:
            s = open(p, encoding="utf-8").read()
        except (UnicodeDecodeError, OSError):
            continue
        if re.search(r"NUCLEI_IMAGE\s*,", s) and '"/templates/"' in s:
            sites.append(os.path.relpath(p, ROOT))
            assert "assert_nuclei_safe" in s, p
    assert len(sites) >= 3, sites


# ------------------------------------------------------------------ allowlist
def test_template_outside_allowlist_rejected(tmp_path):
    files = {"ok.yaml": OK}
    d = _tdir(tmp_path, dict(files, **{"extra.yaml": OK.replace("ok", "extra")}))
    allowed, _ = NG.load_allowlist(_allow(tmp_path, files))
    with pytest.raises(NG.NucleiSafetyError, match="ngoai allowlist"):
        NG.verify_templates(str(d), allowed)


def test_template_with_wrong_hash_rejected(tmp_path):
    d = _tdir(tmp_path, {"ok.yaml": OK + "# sua 1 byte\n"})
    allowed, _ = NG.load_allowlist(_allow(tmp_path, {"ok.yaml": OK}))
    with pytest.raises(NG.NucleiSafetyError, match="lech sha256"):
        NG.verify_templates(str(d), allowed)


def test_subdir_and_empty_dir_rejected(tmp_path):
    allowed = {"ok.yaml": _sha(OK)}
    d = _tdir(tmp_path, {"ok.yaml": OK})
    (d / "sub").mkdir()
    with pytest.raises(NG.NucleiSafetyError):
        NG.verify_templates(str(d), allowed)
    e = tmp_path / "empty"
    e.mkdir()
    with pytest.raises(NG.NucleiSafetyError, match="rong"):
        NG.verify_templates(str(e), allowed)


def test_baseline_adapter_rejects_unlisted_template_before_docker(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(AN, "run_tool", lambda cmd, t, input=None: seen.append(cmd) or ("", 1, "ok"))
    d = _tdir(tmp_path, {"ok.yaml": OK, "rogue.yaml": OK.replace("ok", "rogue")})
    with pytest.raises(NG.NucleiSafetyError):
        AN._run_nuclei("http://a.example.lab", str(d), "10.10.0.53", "range_net", 5,
                       allowlist=_allow(tmp_path, {"ok.yaml": OK}))
    assert seen == []


def test_library_runner_rejects_unlisted_template_before_docker(monkeypatch, tmp_path):
    root = _fake_allow_dir(monkeypatch, tmp_path, {"tech": {"ok.yaml": OK}})
    (root / "tech" / "rogue.yaml").write_text(OK.replace("ok", "rogue"))
    seen = []
    monkeypatch.setattr(RN, "sh", lambda cmd, check=True, **kw: seen.append(cmd))
    with pytest.raises(NG.NucleiSafetyError, match="ngoai allowlist"):
        _lab(tmp_path).nuclei({"url": "http://a.example.lab", "group": "tech"}, _State(), "a1")
    assert seen == [] and not list(tmp_path.glob("*.hosts"))


def test_baseline_allowlist_matches_repo_templates():
    allowed, h = NG.load_allowlist(AN.ALLOWLIST)
    d = os.path.join(ROOT, "range", "nuclei", "templates")
    assert NG.verify_templates(d, allowed) == sorted(allowed)
    assert len(h) == 64


def test_library_allowlist_items_have_sha256_and_file_hash_recorded():
    na = RS.nuclei_allowlist()
    for g, v in na["groups"].items():
        assert v["items"] and all(re.fullmatch(r"[0-9a-f]{64}", t["sha256"]) for t in v["items"])
        assert len(RS.nuclei_allowed(g)) == len(v["items"])          # ten file duy nhat trong nhom
    with open(RS.NUCLEI_ALLOWLIST_JSON, "rb") as fh:
        assert RS.nuclei_allowlist_sha256() == hashlib.sha256(fh.read()).hexdigest()


def test_run_manifest_records_allowlist_hash(monkeypatch):
    import p4_run
    monkeypatch.setattr(p4_run.PV, "sh", lambda *a, **k: types.SimpleNamespace(stdout="abc\n"))
    res = {"template": "t01", "seed": 1, "library": {"nuclei_allowlist_sha256": "f" * 64, "per_action": {}}}
    assert p4_run.manifest_extra(res)["nuclei_allowlist_sha256"] == "f" * 64


@pytest.mark.skipif(not os.path.isdir(RS.NUCLEI_ALLOW_DIR), reason="khong co D:/lab-cache/nuclei-allow")
def test_real_allow_dir_passes_preflight():
    import p4_run
    got = p4_run.nuclei_preflight()
    assert got == {g: v["templates"] for g, v in RS.nuclei_allowlist()["groups"].items()}
