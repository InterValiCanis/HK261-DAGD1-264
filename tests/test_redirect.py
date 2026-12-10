import json

import pytest

from reconf.schema import Action
from reconf.actions import _docker, http_probe, nuclei
from reconf.actions import nuclei_guard as NG
from reconf.actions._docker import assert_no_redirect, RedirectFlagError


@pytest.mark.parametrize("flag", ["-fr", "-follow-redirects", "-fhr", "-follow-host-redirects",
                                  "-maxr", "-max-redirects=3", "-mr", "-FR"])
def test_builder_guard_raises_on_redirect_flag(flag):
    with pytest.raises(RedirectFlagError):
        assert_no_redirect(["docker", "run", "img", "-u", "http://x.example.lab", flag])


def test_builder_guard_allows_plain_command():
    cmd = ["docker", "run", "img", "-u", "http://x.example.lab", "-json", "-location", "-dr"]
    assert assert_no_redirect(cmd) == cmd


def _allow(tmp_path, tdir):
    """Allowlist chua dung cac file trong tdir (de test chot redirect, khong phai chot allowlist)."""
    p = tmp_path / "allow.json"
    p.write_text(json.dumps({"templates": {f.name: NG.sha256_lf(str(f)) for f in tdir.iterdir()}}))
    return str(p)


@pytest.fixture
def captured(monkeypatch):
    seen = []
    def fake_run_tool(cmd, timeout_s, input=None):
        seen.append(cmd)
        return "", 1, "ok"
    monkeypatch.setattr(http_probe, "run_tool", fake_run_tool)
    monkeypatch.setattr(nuclei, "run_tool", fake_run_tool)
    return seen


def test_http_builders_never_follow(captured, tmp_path):
    http_probe._run_httpx("http://a.example.lab", "10.10.0.53", "range_net", 5)
    http_probe._run_httpx_list(["http://a.example.lab/x"], "10.10.0.53", "range_net", 5, 60)
    tdir = tmp_path / "t"; tdir.mkdir()
    (tdir / "ok.yaml").write_text("id: ok\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/admin']\n")
    nuclei._run_nuclei("http://a.example.lab", str(tdir), "10.10.0.53", "range_net", 5, allowlist=_allow(tmp_path, tdir))
    assert len(captured) == 3
    for cmd in captured:
        assert not ({a.split("=")[0] for a in cmd} & _docker.REDIRECT_FLAGS)
    assert "-dr" in captured[2]


def test_nuclei_template_with_redirects_rejected(captured, tmp_path):
    tdir = tmp_path / "t"; tdir.mkdir()
    (tdir / "bad.yaml").write_text("id: bad\nhttp:\n  - method: GET\n    redirects: true\n    path: ['{{BaseURL}}/']\n")
    with pytest.raises(RedirectFlagError):
        nuclei._run_nuclei("http://a.example.lab", str(tdir), "10.10.0.53", "range_net", 5, allowlist=_allow(tmp_path, tdir))
    assert captured == []


def test_location_recorded_as_candidate_only():
    rec = {"url": "http://redir.example.lab/a/b", "status_code": 302, "location": "../c"}
    assert http_probe.redirect_candidates(rec) == [
        {"from": "http://redir.example.lab/a/b", "status": 302, "location": "http://redir.example.lab/c"}]
    assert http_probe.redirect_candidates({"url": "http://x/", "status_code": 200, "location": "http://y/"}) == []
    abs_loc = {"url": "http://redir.example.lab/", "status_code": 301, "location": "http://10.10.9.9/"}
    assert http_probe.redirect_candidates(abs_loc)[0]["location"] == "http://10.10.9.9/"
