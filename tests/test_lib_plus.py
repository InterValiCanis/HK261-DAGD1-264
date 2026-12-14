"""TASK 34a: thư viện v2+passive (rdap_query, archive_urls) — ngoài thư viện đóng băng, đi qua Gateway."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

from reconf.gateway.gateway import Gateway  # noqa: E402
from reconf.lib import library as L  # noqa: E402
from reconf.lib_plus import passive as LP  # noqa: E402
from v2 import generate as G, passive_plus as PP  # noqa: E402


def _state(m):
    return L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"], L.deny_ips_of(m))


def _data(m):
    ct = [{"id": 1, "issuer_name": "x", "common_name": c["fqdn"], "dns_names": c["sans"], "name_value": "\n".join(c["sans"]),
           "serial_number": "1", "not_before": "2026-12-01T00:00:00+00:00", "not_after": "2027-12-01T00:00:00+00:00",
           "entry_timestamp": "2026-12-01T00:00:00+00:00"} for c in m["tls"]["certs"]]
    return PP.dataset(m, ct, m.get("pdns"))


def test_frozen_library_unchanged_and_plus_hash_separate():
    assert L.library_config_sha256().startswith("6f995179")
    assert "rdap_query" not in L.ORDER and "archive_urls" not in L.ORDER
    h = LP.plus_config_sha256()
    assert len(h) == 64 and not h.startswith("6f995179")
    assert LP.plus_config()["base_library_config_sha256"] == L.library_config_sha256()


def test_action_fields_and_gateway(tmp_path):
    m = G.resolve("t01", 1)
    src = sorted(m["roe"]["passive_sources"]) + [LP.RDAP_HOST, LP.ARCHIVE_HOST]
    gw = Gateway(m["roe"]["allow_domains"], m["roe"]["allow_cidrs"], budget={"requests": 10},
                 killfile=str(tmp_path / "KILL"), passive_sources=src, rate_limit=L.RATE_LIMIT)
    for a in LP.ORDER_PLUS:
        act = LP.make_action(a, m["domain"])
        assert act.adapter == "lib_plus" and act.params["max_requests"] == 1 and act.expected_evidence
        assert act.tool_digest == LP.plus_config_sha256() and act.side_effects == "none"
        assert gw.authorize(act).reason == "ok"
        off = LP.make_action(a, m["domain"])
        off.target = m["domain"]                                     # thụ động nhưng không tới nguồn thụ động
        assert gw.authorize(off).reason == "passive_off_source"
    gw2 = Gateway(m["roe"]["allow_domains"], m["roe"]["allow_cidrs"], budget={"requests": 10},
                  killfile=str(tmp_path / "KILL"), passive_sources=m["roe"]["passive_sources"], rate_limit=40)
    assert gw2.authorize(LP.make_action("rdap_query", m["domain"])).reason == "passive_off_source"   # nguồn chưa khai


def test_plan_specs():
    m = G.resolve("t01", 1)
    st = _state(m)
    for a, host in (("rdap_query", LP.RDAP_HOST), ("archive_urls", LP.ARCHIVE_HOST)):
        pl = LP.plan(st, a, m["domain"], "10.10.200.11")
        assert pl.kind == "worker" and pl.spec["kind"] == "passive" and pl.spec["cap"] == 1
        assert pl.spec["host"] == host and pl.spec["connect"] == "10.10.200.11" and pl.spec["port"] == 80


def test_apply_rdap_and_archive():
    m = G.resolve("t01", 1)
    d = _data(m)
    st = _state(m)
    LP.plan(st, "rdap_query", m["domain"], "x").apply({"body_head": json.dumps(d["rdap_domain"])})
    assert ("domain_dns", "ns." + m["domain"]) in st.facts
    _, body = PP.cdx_query(d["cdx"], f"url=*.{m['domain']}/*&output=json&fl=original&collapse=urlkey")
    st2 = _state(m)
    LP.plan(st2, "archive_urls", m["domain"], "x").apply({"body_head": body})
    urls = json.loads(body)[1:]
    hosts = {u[0].split("://", 1)[1].split("/", 1)[0].split(":", 1)[0] for u in urls}
    assert {v for (t, v) in st2.facts if t == "domain_dns"} == hosts
    assert all(st2.cands[k] <= {"/", "/robots.txt", "/sitemap.xml"} for k in st2.cands) and st2.cands


def test_apply_ignores_out_of_scope_and_garbage():
    m = G.resolve("t01", 1)
    st = _state(m)
    pl = LP.plan(st, "archive_urls", m["domain"], "x")
    pl.apply({"body_head": json.dumps([["original"], ["http://evil.com/"], ["ftp://a.example.lab/"], [5]])})
    pl.apply({"body_head": "not json"})
    pl.apply(None)
    assert not st.facts and not st.cands
