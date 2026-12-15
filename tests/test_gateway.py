import pytest

from reconf.schema import Action
from reconf.gateway.gateway import Gateway, cost_bound


def _gw(tmp_path, budget=None):
    return Gateway(allow_domains=["example.lab"], allow_cidrs=["10.10.0.0/24"],
                   budget=budget if budget is not None else {"requests": 100}, killfile=str(tmp_path / "KILL"))


def _probe(target):
    return Action(name="http_probe", adapter="httpx", target=target, params={"port": 80})


@pytest.mark.parametrize("target", ["10.10.1.5", "192.168.1.1", "8.8.8.8", "::1"])
def test_out_of_scope_by_ip(tmp_path, target):
    d = _gw(tmp_path).authorize(_probe(target))
    assert not d.allow and d.reason == "out_of_scope"


@pytest.mark.parametrize("target", ["evil.com", "example.lab.evil.com", "notexample.lab", "example.labx"])
def test_out_of_scope_by_domain(tmp_path, target):
    d = _gw(tmp_path).authorize(_probe(target))
    assert not d.allow and d.reason == "out_of_scope"


@pytest.mark.parametrize("target", ["example.lab", "WWW.Example.LAB", "a.b.example.lab", "10.10.0.11"])
def test_in_scope(tmp_path, target):
    assert _gw(tmp_path).authorize(_probe(target)).allow


def test_cost_bound_from_params():
    wl = ["a", "b", "c"]
    assert cost_bound(Action("passive_dns", "dnsx", "example.lab", {"wordlist": wl}))["requests"] == 4
    assert cost_bound(Action("passive_dns", "dnsx", "example.lab",
                             {"wordlist": wl, "wildcard_filter": False}))["requests"] == 3
    assert cost_bound(Action("naabu", "naabu", "h.example.lab", {"ports": "22,80,8000-8002"}))["requests"] == 5
    cd = cost_bound(Action("content_discovery", "httpx", "h.example.lab", {"wordlist": wl}, timeout_s=10))
    assert cd == {"requests": (3 + 1) * 4, "wall_ms": 10000 * 4}
    assert cost_bound(Action("passive_dns", "fake", "example.lab")) is None


def test_budget_overflow_by_c_max(tmp_path):
    gw = _gw(tmp_path, {"requests": 10})
    big = Action("naabu", "naabu", "h.example.lab", {"ports": "1-11"})       # c_max 11 > 10
    small = Action("naabu", "naabu", "h.example.lab", {"ports": "1-10"})     # c_max 10 == 10
    assert gw.authorize(big).reason == "budget_exceeded"
    assert gw.authorize(small).allow
    gw.charge({"requests": 1})                                               # spent 1 -> 1 + 10 > 10
    assert gw.authorize(small).reason == "budget_exceeded"
    assert gw.authorize(_probe("h.example.lab")).allow                       # 1 + 1 <= 10


def test_budget_checks_every_dimension(tmp_path):
    gw = _gw(tmp_path, {"requests": 100, "wall_ms": 5000})
    slow = Action("http_probe", "httpx", "h.example.lab", {"port": 80}, timeout_s=30)   # wall c_max 30000
    assert gw.authorize(slow).reason == "budget_exceeded"


def test_unbounded_cost_denied(tmp_path):
    d = _gw(tmp_path).authorize(Action("passive_dns", "fake", "example.lab"))
    assert not d.allow and d.reason == "unbounded_cost"


def test_kill_switch_precedes_everything(tmp_path):
    gw = _gw(tmp_path)
    (tmp_path / "KILL").write_text("")
    for a in (_probe("www.example.lab"), _probe("evil.com")):
        assert gw.authorize(a).reason == "kill_switch"


def test_bridge_gateway_denied_by_default_without_any_parameter():
    """TASK 37a 4c (hoi quy su co 12/12 ~00:55: ip_sweep quet 10.10.0.1 = may host): nguoi goi KHONG truyen deny_ips van bi chan."""
    from reconf.gateway.gateway import Gateway, bridge_gateways
    from reconf.schema import Action
    act = lambda t, **p: Action(name="ip_sweep" if "/" in t else "ports_web", adapter="lib", target=t, params=p)
    g = Gateway(["example.lab"], ["10.10.0.0/24"])
    assert not g.in_scope("10.10.0.1") and g.in_scope("10.10.0.2")
    assert g.authorize(act("10.10.0.1")).reason == "out_of_scope"
    assert g.authorize(act("10.10.0.2", ips=["10.10.0.1", "10.10.0.2"])).reason == "out_of_scope"
    assert g.authorize(act("10.10.0.0/24")).reason == "out_of_scope"                # dai chua may host, khong liet ke IP
    assert g.authorize(act("10.10.0.2", ips=["10.10.0.2"])).allow      # dich dang dai: dong range-v2 luon tu choi
    assert not Gateway(["example.lab"], ["10.10.0.0/24"], deny_ips=[]).in_scope("10.10.0.1")        # khong tat duoc
    both = Gateway(["example.lab"], ["10.10.0.0/24"], deny_ips=["10.10.0.9"])
    assert not both.in_scope("10.10.0.1") and not both.in_scope("10.10.0.9")                        # chi them
    assert {str(x) for x in bridge_gateways(["10.10.0.0/16", "10.20.0.0/24", "10.9.9.9/32"])} == {"10.10.0.1", "10.20.0.1"}
