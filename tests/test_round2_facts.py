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


def test_short_body_retried_fixed_times_keeps_longest(monkeypatch):
    """Juice serve-index qua proxy: than ngan hon Content-Length, so byte nhan thay doi theo lan (9596 / 7879)."""
    import attack_worker as AW
    seq = iter([7879, 9596, 7879, 9596, 7879, 7879])
    calls = []

    def fake(*a, **k):
        n = next(seq)
        calls.append(n)
        return {"status": 200, "length": n, "short": True, "body_head": "x" * n}
    monkeypatch.setattr(AW, "fetch", fake)
    m = AW.Meter(100)
    m.short_left = 1
    r = {"scheme": "http", "connect": "10.0.0.1", "port": 80, "path": "/ftp/q/"}
    res = AW._get(m, r)
    assert res["length"] == 9596 and m.sent == 1 + AW.SHORT_RETRIES == 3 and res["short_retried"] == 2
    res = AW._get(m, r)                                       # het luot (short_left = 0) -> khong hoi lai
    assert m.sent == 4 and "short_retried" not in res
    assert AW.SHORT_RETRIES == L.SHORT_RETRIES


def test_short_retry_budget_in_c_max_and_spec():
    st = _st()
    k = "http://a.zz.lab:80"
    st.origins[k] = {"ip": "10.9.0.5", "live": True}
    st.live_origins = lambda: [k]
    p = L.params(st, "crawl_shallow", k)
    pl = L.plan(st, "crawl_shallow", k, p, {})
    assert pl.spec["short_max"] == L.SHORT_MAX and pl.spec["cap"] == L.c_max(p) - L.step_cost("crawl_shallow")
    assert L.short_cost("ip_sweep") == 0 and L.short_cost("crawl_shallow") == L.SHORT_MAX * L.SHORT_RETRIES


def test_caddy_access_log_written_readable(tmp_path):
    """VM Linux: Caddy mac dinh tao access.log 0600 root -> harness PermissionError (Azure t03-s1 vong 2) -> mode 0644."""
    sys.path.insert(0, os.path.join(ROOT, "range", "gen"))
    from v2 import generate as G
    out, m, _ = G.build("t03", 1, out=str(tmp_path / "b"), certs=False, et_open=False, slot=7, mode="ceiling")
    cf = open(os.path.join(out, "proxy", "Caddyfile"), encoding="utf-8").read()
    blocks = [b for b in cf.split("\n\n") if "reverse_proxy" in b]
    assert blocks and all("output file /logs/access.log {\n            mode 0644\n        }" in b for b in blocks)
