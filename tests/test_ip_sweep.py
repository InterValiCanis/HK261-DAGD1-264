"""VONG 2 (TASK 22 muc 6, SV duyet 11/12 ~17:03): ip_sweep chi quet dai IP KHAI trong ROE (allow_cidrs)."""
import os
import socket
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
import attack_worker as AW  # noqa: E402
from reconf.gateway.gateway import Gateway  # noqa: E402
from reconf.lib import library as L  # noqa: E402


def test_gateway_cidr_must_be_inside_allow_cidrs():
    gw = Gateway(["example.lab"], ["10.10.0.0/24"])
    assert gw.in_scope("10.10.0.0/24") and gw.in_scope("10.10.0.64/26")
    assert not gw.in_scope("10.10.0.0/23") and not gw.in_scope("10.10.1.0/24") and not gw.in_scope("10.10.0.1/24")
    assert not gw.in_scope("0.0.0.0/0")


def test_targets_params_cmax_only_roe_ranges():
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    assert L.targets(st, "ip_sweep") == ["10.10.0.0/24"]
    st.ips |= {"10.10.0.53", "10.10.0.10"}
    p = L.params(st, "ip_sweep", "10.10.0.0/24")
    assert len(p["ips"]) == 254 - 2 and "10.10.0.10" not in p["ips"] and "10.10.0.0" not in p["ips"]
    assert p["ports"] == L.SWEEP_PORTS == [80, 443, 3000, 5000, 8000, 8080, 8443, 9000, 9001]
    assert L.c_max(p) == 252 * 9 + L.step_cost("ip_sweep")
    big = L.State("example.lab", "10.0.0.53", ["10.0.0.0/16"])
    assert L.targets(big, "ip_sweep") == []                    # > SWEEP_MAX_ADDR -> khong quet


def test_apply_adds_ip_fact_only_for_hosts_with_open_port():
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    p = L.params(st, "ip_sweep", "10.10.0.0/24")
    pl = L.plan(st, "ip_sweep", "10.10.0.0/24", p, {})
    assert pl.spec["kind"] == "sweep" and pl.spec["ips"] == p["ips"]
    pl.apply([{"ip": "10.10.0.68", "port": 80, "state": "closed"}, {"ip": "10.10.0.68", "port": 9000, "state": "open"},
              {"ip": "10.10.0.69", "port": 80, "state": "filtered"}, {"ip": "10.10.0.70", "port": 80, "state": "closed"}])
    assert st.ips == {"10.10.0.68"} and ("ip", "10.10.0.68") in st.facts
    assert st.ports["10.10.0.68"] == {80: "closed", 9000: "open"} and "10.10.0.69" not in st.ports
    assert "10.10.0.68" in L.targets(st, "ports_web")          # IP moi -> cac action quet cong chay tiep


class _Meter:
    n = 0

    def take(self):
        self.n += 1


def test_worker_sweep_skips_silent_hosts():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    try:
        m = _Meter()
        out = AW.do_sweep({"ips": ["127.0.0.1", "192.0.2.1"], "ports": [port, 1], "timeout": 0.3}, m)
    finally:
        srv.close()
    by = [(r["ip"], r["port"], r["state"]) for r in out]
    assert by[0] == ("127.0.0.1", port, "open") and by[1][:2] == ("127.0.0.1", 1)
    assert [x for x in by if x[0] == "192.0.2.1"] == [("192.0.2.1", port, "filtered")]   # 1 lan thu roi bo
    assert m.n == len(out) == 3


def test_bridge_gateway_is_out_of_scope_everywhere():
    """Gateway bridge (= may host) nam trong allow_cidrs nhung ROE deny_ips: khong quet, Gateway tu choi."""
    import json as _json
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "range", "gen"))
    from v2 import generate as G
    from reconf.gateway.gateway import Gateway
    from reconf.schema import Action
    m = G.resolve("t01", 1)
    gw_ip = "10.10.0.1"
    assert L.deny_ips_of(m) == [gw_ip] and "deny_ips" not in m["roe"]          # suy ra, manifest khong doi
    st = L.State("example.lab", "10.10.0.53", m["roe"]["allow_cidrs"], L.deny_ips_of(m))
    p = L.params(st, "ip_sweep", "10.10.0.0/24")
    assert gw_ip not in p["ips"] and len(p["ips"]) == 253 and not st.in_scope_ip(gw_ip)
    g = Gateway(m["roe"]["allow_domains"], m["roe"]["allow_cidrs"], deny_ips=L.deny_ips_of(m))
    assert not g.in_scope(gw_ip) and g.in_scope("10.10.0.2")
    assert g.authorize(Action(name="ports_web", adapter="lib", target=gw_ip, params={})).reason == "out_of_scope"
    bad = Action(name="ip_sweep", adapter="lib", target="10.10.0.0/24", params={"ips": [gw_ip, "10.10.0.2"]})
    assert g.authorize(bad).reason == "out_of_scope"
    ok = Action(name="ip_sweep", adapter="lib", target="10.10.0.0/24", params={"ips": p["ips"]})
    assert g.authorize(ok).allow
    assert _json.dumps(m["roe"]).count(gw_ip) == 0


def test_bridge_gateway_denied_by_default_without_any_parameter():
    """TASK 37a 4c (hoi quy su co 12/12 ~00:55: ip_sweep quet 10.10.0.1 = may host): nguoi goi KHONG truyen deny_ips van bi chan."""
    from reconf.gateway.gateway import Gateway, bridge_gateways
    from reconf.schema import Action
    act = lambda t, **p: Action(name="ip_sweep" if "/" in t else "ports_web", adapter="lib", target=t, params=p)
    g = Gateway(["example.lab"], ["10.10.0.0/24"])
    assert not g.in_scope("10.10.0.1") and g.in_scope("10.10.0.2")
    assert g.authorize(act("10.10.0.1")).reason == "out_of_scope"
    assert g.authorize(act("10.10.0.0/24", ips=["10.10.0.1", "10.10.0.2"])).reason == "out_of_scope"
    assert g.authorize(act("10.10.0.0/24")).reason == "out_of_scope"                # dai chua may host, khong liet ke IP
    assert g.authorize(act("10.10.0.0/24", ips=["10.10.0.2"])).allow
    assert not Gateway(["example.lab"], ["10.10.0.0/24"], deny_ips=[]).in_scope("10.10.0.1")        # khong tat duoc
    both = Gateway(["example.lab"], ["10.10.0.0/24"], deny_ips=["10.10.0.9"])
    assert not both.in_scope("10.10.0.1") and not both.in_scope("10.10.0.9")                        # chi them
    assert {str(x) for x in bridge_gateways(["10.10.0.0/16", "10.20.0.0/24", "10.9.9.9/32"])} == {"10.10.0.1", "10.20.0.1"}


def test_library_sweep_without_deny_list_is_refused_by_gateway():
    """Thu vien dung State thieu deny_ips -> danh sach IP con may host -> Gateway tu choi ca lan goi (fail closed)."""
    from reconf.gateway.gateway import Gateway
    from reconf.schema import Action
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    ips = L.params(st, "ip_sweep", "10.10.0.0/24")["ips"]
    g = Gateway(["example.lab"], ["10.10.0.0/24"])
    a = Action(name="ip_sweep", adapter="lib", target="10.10.0.0/24", params={"ips": ips})
    assert ("10.10.0.1" in ips) != g.authorize(a).allow
