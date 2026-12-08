"""ROE passive_sources: chi action thu dong (ct_lookup) duoc toi nguon thu dong; action thu dong chi toi nguon thu dong."""
import pytest

from reconf.schema import Action
from reconf.gateway.gateway import Gateway, PASSIVE_ACTIONS, cost_bound


def _gw(tmp_path, passive=("ct.passive.lab",)):
    return Gateway(allow_domains=["example.lab"], allow_cidrs=["10.10.0.0/24"], budget={"requests": 100},
                   killfile=str(tmp_path / "KILL"), passive_sources=list(passive))


def _act(name, target, **params):
    return Action(name=name, adapter="x", target=target, params=params)


def test_ct_lookup_is_passive():
    assert "ct_lookup" in PASSIVE_ACTIONS
    assert cost_bound(_act("ct_lookup", "ct.passive.lab"))["requests"] == 1


@pytest.mark.parametrize("target", ["ct.passive.lab", "CT.Passive.LAB", "ct.passive.lab."])
def test_passive_action_allowed_on_passive_source(tmp_path, target):
    d = _gw(tmp_path).authorize(_act("ct_lookup", target, domain="example.lab"))
    assert d.allow, d.reason


@pytest.mark.parametrize("name,params", [("http_probe", {"port": 80}), ("naabu", {"ports": "80,443"}),
                                         ("nuclei", {}), ("content_discovery", {"wordlist": ["a"]}),
                                         ("passive_dns", {"wordlist": ["www"]})])
def test_active_action_denied_on_passive_source(tmp_path, name, params):
    d = _gw(tmp_path).authorize(_act(name, "ct.passive.lab", **params))
    assert not d.allow and d.reason == "active_on_passive_source"


@pytest.mark.parametrize("target", ["www.example.lab", "10.10.0.11", "evil.com", "other.passive.lab"])
def test_passive_action_denied_off_source(tmp_path, target):
    d = _gw(tmp_path).authorize(_act("ct_lookup", target))
    assert not d.allow and d.reason == "passive_off_source"


def test_passive_source_does_not_widen_active_scope(tmp_path):
    gw = _gw(tmp_path)
    assert not gw.in_scope("ct.passive.lab")
    assert gw.authorize(_act("http_probe", "www.example.lab", port=80)).allow


def test_no_passive_sources_denies_ct_lookup(tmp_path):
    d = _gw(tmp_path, passive=()).authorize(_act("ct_lookup", "ct.passive.lab"))
    assert not d.allow and d.reason == "passive_off_source"


def test_kill_switch_precedes_passive(tmp_path):
    (tmp_path / "KILL").write_text("x")
    d = _gw(tmp_path).authorize(_act("ct_lookup", "ct.passive.lab"))
    assert not d.allow and d.reason == "kill_switch"


def test_passive_charged_against_budget(tmp_path):
    gw = Gateway(["example.lab"], ["10.10.0.0/24"], budget={"requests": 1}, killfile=str(tmp_path / "KILL"),
                 passive_sources=["ct.passive.lab"])
    a = _act("ct_lookup", "ct.passive.lab")
    assert gw.authorize(a).allow
    gw.charge({"requests": 1})
    assert gw.authorize(a).reason == "budget_exceeded"
