import os

import pytest

from reconf.schema import canon_domain, canon_ip, canon_service, canon_technology, canon_url
from reconf.telemetry import (collect_ids_alerts, collect_waf_alerts, collect_zeek_events,
                              collect_zeek_notices)

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def _lines(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return fh.read().splitlines()


@pytest.mark.parametrize("raw,want", [
    ("WWW.Example.LAB.", "www.example.lab"), ("  api.example.lab ", "api.example.lab")])
def test_canon_domain(raw, want):
    assert canon_domain(raw) == want


def test_canon_ip_service_tech():
    assert canon_ip(" 10.10.0.11 ") == "10.10.0.11"
    assert canon_ip("FE80::0001") == "fe80::1"
    with pytest.raises(ValueError):
        canon_ip("10.10.0.256")
    assert canon_service("10.10.0.11", 8080, " HTTP ") == "10.10.0.11:8080/http"
    assert canon_technology(" Nginx ") == "nginx"


@pytest.mark.parametrize("raw,want", [
    ("HTTP://WWW.Example.lab:80/Login/", "http://www.example.lab/Login"),
    ("http://www.example.lab", "http://www.example.lab/"),
    ("https://a.example.lab:443/x#frag", "https://a.example.lab/x"),
    ("http://a.example.lab:8080/x?q=1", "http://a.example.lab:8080/x?q=1"),
])
def test_canon_url(raw, want):
    assert canon_url(raw) == want


def test_eve_dedup_5tuple_sid():
    got = collect_ids_alerts(_lines("eve_sample.json"))
    # 2 dong dau trung 5-tuple + sid (bat -i any 2 lan) -> 1; port 40001 khac -> them 1; sid khac -> rieng
    assert got == {"ids:1000002|3": 2, "ids:2010935|2": 1}


def test_zeek_http_dns_parser():
    got = collect_zeek_events(_lines("zeek_http.log"), _lines("zeek_dns.log"))
    assert got == {"zeek:http|GET": 2, "zeek:http|HEAD": 1, "zeek:dns|A": 2, "zeek:dns|AAAA": 1}


def test_zeek_notice_parser():
    assert collect_zeek_notices(_lines("zeek_notice.log")) == {
        "zeek:notice|Scan::Port_Scan": 2, "zeek:notice|Scan::Address_Scan": 1}


def test_modsec_audit_parser_skips_meta_and_noise():
    lines = _lines("modsec_audit.log")
    assert collect_waf_alerts(lines) == {"waf:930130|CRITICAL": 2, "waf:920440|CRITICAL": 1}
    assert collect_waf_alerts(lines, include_meta=True)["waf:949110|EMERGENCY"] == 2
