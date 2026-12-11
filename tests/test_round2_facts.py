"""TASK 26 / 26-6: ghi fact khi CO tin hieu (ten goc NOERROR, luat header tren moi phan hoi, api_docs cho chi muc REST,
chung chi mac dinh theo IP). Fixture tong hop, offline."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
from reconf.lib import library as L  # noqa: E402


def _st():
    st = L.State("zz.lab", "10.9.0.53", ["10.9.0.0/24"])
    return st


def test_apex_noerror_without_a_record_is_domain_fact():
    st = _st()
    p = {"action": "dns_brute_small", "wordlist": "dns_small", "n": 0, "extra_names": []}
    pl = L._plan(st, "dns_brute_small", "zz.lab", dict(L.params(st, "dns_brute_small", "zz.lab")), {})
    pl.apply([{"name": "zz.lab", "rcode": 0, "a": [], "cname": [], "ns": []},
              {"name": "nope.zz.lab", "rcode": 3, "a": []}])
    assert ("domain_dns", "zz.lab") in st.facts and ("domain_dns", "nope.zz.lab") not in st.facts
    st2 = _st()
    pl = L._plan(st2, "dns_brute_small", "zz.lab", dict(L.params(st2, "dns_brute_small", "zz.lab")), {})
    pl.apply([{"name": "zz.lab", "rcode": 3, "a": []}])                    # NXDOMAIN -> khong
    assert ("domain_dns", "zz.lab") not in st2.facts
    assert p                                                                # (tham so mau chi de doc)


def test_header_rules_on_non_exists_responses_body_rules_not():
    st = _st()
    k = "https://a.zz.lab:443"
    st.origins[k] = {"ip": "10.9.0.5", "live": True}
    L.record_http(st, "cd_generic", k, "/x", {"status": 429, "headers": {"server": "Caddy"}, "body_head": ""})
    assert ("technology", "caddy") in st.facts
    L.record_http(st, "cd_generic", k, "/y", {"status": 404, "headers": {"server": "nginx/1.27.5"},
                                               "body_head": "<title>Grafana</title>"})
    assert ("exposure", f"version_disclosure:{k}#header:server") in st.facts      # luat header da khoa
    assert ("technology", "grafana") not in st.facts                               # luat than: chi exists
    assert not any(t == "endpoint" for t, _ in st.facts)


def test_api_docs_rule_covers_rest_index():
    body = json.dumps({"name": "x", "namespaces": ["zz/v1"], "routes": {"/": {"methods": ["GET"]}}})
    assert "api_docs" in L.exposures_of("/zzapi/", {"status": 200, "body_head": body})
    assert "api_docs" not in L.exposures_of("/zzapi/", {"status": 200, "body_head": '{"routes": {}}'})


def test_tls_by_ip_without_sni_and_default_cert_signature():
    st = _st()
    st.ports["10.9.0.5"] = {443: "open", 80: "open"}
    st.add_name("a.zz.lab", "dns", ["10.9.0.5"])
    ts = L.targets(st, "tls_san")
    assert ts == ["a.zz.lab:443", "10.9.0.5:443"]
    pl = L._plan(st, "tls_san", "10.9.0.5:443", L.params(st, "tls_san", "10.9.0.5:443"), {})
    assert pl.spec["targets"] == [{"ip": "10.9.0.5", "port": 443, "sni": None}]
    pl.apply([{"ip": "10.9.0.5", "port": 443, "sni": None, "sans": ["b.zz.lab", "x.y.traefik.default"],
               "subject_cn": ["TRAEFIK DEFAULT CERT"], "issuer": ["TRAEFIK DEFAULT CERT"]}])
    assert ("technology", "traefik") in st.facts and ("domain_dns", "b.zz.lab") in st.facts
    assert L.cert_tech({"subject_cn": ["a.zz.lab"], "issuer": ["Zz CA"]}) == set()


def test_library_hash_covers_code():
    assert L.library_config()["code_sha256"] == L._code_sha256() and len(L.CODE_SHA256) == 64
