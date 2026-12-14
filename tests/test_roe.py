"""TASK 32f: ROE đầy đủ + lý do từ chối mới của Gateway (mỗi lý do một test) + validate-roe kiểm trường."""
import threading

import pytest

from reconf.schema import Action
from reconf.gateway.gateway import Gateway
from reconf.gateway import roe as R

SCOPE = {"allow_domains": ["example.lab"], "allow_cidrs": ["10.10.0.0/24"], "passive_sources": ["ct.passive.lab"]}
T0 = R.parse_ts("2026-12-14T00:00:00Z")


def _roe(**kw):
    base = dict(owner="lab owner", valid_from="2026-12-14T00:00:00Z", valid_until="2026-12-15T00:00:00Z",
                allowed_actions=["http_probe", "naabu", "ct_lookup"], budget={"requests": 100, "bytes": 10_000},
                rate_limit=40, max_bytes_per_request=50)
    base.update(kw)
    return R.full_roe(SCOPE, **base)


def _gw(tmp_path, roe=None, now=T0 + 3600):
    roe = roe or _roe()
    return Gateway(roe["allow_domains"], roe["allow_cidrs"], killfile=str(tmp_path / "KILL"),
                   clock=lambda: now, **R.gateway_kwargs(roe))


def _probe(target="10.10.0.5", **p):
    return Action(name="http_probe", adapter="httpx", target=target, params={"port": 80, "rate": 10, **p})


def test_full_roe_allows_in_window(tmp_path):
    assert _gw(tmp_path).authorize(_probe()).reason == "ok"


@pytest.mark.parametrize("now", [T0 - 1, R.parse_ts("2026-12-15T00:00:00Z"), T0 + 2 * 86400])
def test_refuse_outside_window(tmp_path, now):
    d = _gw(tmp_path, now=now).authorize(_probe())
    assert not d.allow and d.reason == "outside_roe_window"


def test_refuse_action_not_listed(tmp_path):
    a = Action(name="content_discovery", adapter="httpx", target="10.10.0.5", params={"wordlist": ["a"], "rate": 10})
    d = _gw(tmp_path).authorize(a)
    assert not d.allow and d.reason == "action_not_allowed"


def test_refuse_protocol_not_listed(tmp_path):
    gw = _gw(tmp_path, _roe(allowed_protocols=["dns", "http", "https"]))
    a = Action(name="naabu", adapter="naabu", target="10.10.0.5", params={"ports": "80", "rate": 10})
    d = gw.authorize(a)
    assert not d.allow and d.reason == "protocol_not_allowed"
    assert gw.authorize(_probe()).allow


def test_refuse_byte_budget(tmp_path):
    gw = _gw(tmp_path, _roe(budget={"requests": 1000, "bytes": 120}))   # 1 request x 50 byte / đơn vị
    assert gw.authorize(_probe()).allow
    gw.charge({"requests": 1, "bytes": 80})                              # còn 40 < 50
    d = gw.authorize(_probe())
    assert not d.allow and d.reason == "byte_budget_exceeded"


def test_request_budget_still_separate_reason(tmp_path):
    gw = _gw(tmp_path, _roe(budget={"requests": 1, "bytes": 10_000}))
    gw.charge({"requests": 1})
    assert gw.authorize(_probe()).reason == "budget_exceeded"


def test_refuse_concurrency(tmp_path):
    gw = _gw(tmp_path)
    inner = {}
    started, release = threading.Event(), threading.Event()

    def slow(a):
        started.set()
        release.wait(5)
        return "done"

    t = threading.Thread(target=lambda: inner.setdefault("r", gw.execute(_probe(), slow)))
    t.start()
    assert started.wait(5)
    d, res = gw.execute(_probe(), lambda a: "second")
    release.set()
    t.join(5)
    assert not d.allow and d.reason == "concurrency_exceeded" and res is None
    assert inner["r"][0].allow and inner["r"][1] == "done"
    assert gw.execute(_probe(), lambda a: "after")[1] == "after"           # slot được trả lại


def test_kill_switch_precedes_roe_checks(tmp_path):
    (tmp_path / "KILL").write_text("")
    assert _gw(tmp_path, now=T0 - 1).authorize(_probe()).reason == "kill_switch"


def test_pilot_gateway_unchanged(tmp_path):
    gw = Gateway(["example.lab"], ["10.10.0.0/24"], budget={"requests": 100}, killfile=str(tmp_path / "KILL"))
    assert gw.authorize(_probe()).reason == "ok"
    a = Action(name="content_discovery", adapter="httpx", target="10.10.0.5", params={"wordlist": ["a"]})
    assert gw.authorize(a).allow                                              # không có allowed_actions -> không chặn


def test_validate_ok():
    checks = R.validate(_roe(), known_actions={"http_probe", "naabu", "ct_lookup"})
    assert all(c[1] for c in checks), [c for c in checks if not c[1]]


@pytest.mark.parametrize("mut, name", [
    (lambda r: r.pop("owner"), "đủ trường ROE"),
    (lambda r: r.update(owner=" "), "owner khác rỗng"),
    (lambda r: r.update(valid_until="2026-12-13T00:00:00Z"), "valid_from < valid_until"),
    (lambda r: r.update(valid_from="hôm qua"), "valid_from < valid_until"),
    (lambda r: r.update(allow_cidrs=["10.10.0.0/33"]), "allow_cidrs hợp lệ"),
    (lambda r: r.update(allowed_actions=["exploit"]), "allowed_actions khác rỗng, đều thuộc thư viện"),
    (lambda r: r.update(allowed_protocols=["ssh"]), "allowed_protocols hợp lệ"),
    (lambda r: r.update(budget={"requests": 100}), "budget theo chiều (requests, bytes > 0)"),
    (lambda r: r.update(rate_limit=0), "rate_limit > 0"),
    (lambda r: r.update(concurrency=4), "concurrency = 1"),
    (lambda r: r.update(stop_conditions=["kill_switch"]), "stop_conditions đủ"),
    (lambda r: r.update(max_bytes_per_request=0), "max_bytes_per_request > 0"),
])
def test_validate_rejects(mut, name):
    r = _roe()
    mut(r)
    bad = [c[0] for c in R.validate(r, known_actions={"http_probe", "naabu", "ct_lookup"}) if not c[1]]
    assert name in bad


def test_library_actions_have_protocols():
    from reconf.lib import library as L
    for a in L.ORDER:
        assert R.protocols_of(Action(name=a, adapter="lib", target="x")), a


def test_full_roe_does_not_mutate_scope():
    s = {k: list(v) for k, v in SCOPE.items()}
    r = _roe()
    r["allow_domains"].append("evil.com")
    assert SCOPE == s
