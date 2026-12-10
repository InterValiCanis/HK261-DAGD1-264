import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import p4_ceiling_check as c  # noqa: E402

O = "http://press.example.lab:80"


def _gt(route):
    return {"facts": [{"type": "endpoint", "value": "E", "attributes": {"route": route, "origin": O}}]}


def _fact(value, path):
    return [{"type": "endpoint", "value": value, "attrs": {"origin": O, "path": path}}]


def test_query_route_not_matched_by_bare_root():
    # loi t04-s1: '/?rest_route=/wp/v2/users' bi coi la trung chi vi attacker co '/'
    _, h = c.independent_hits(_gt("/?rest_route=/wp/v2/users"), _fact("http://press.example.lab/", "/"))
    assert h["endpoint"] == {}


def test_query_route_matched_by_same_query():
    f = _fact("http://press.example.lab/?rest_route=/wp/v2/users", "/?rest_route=/wp/v2/users")
    _, h = c.independent_hits(_gt("/?rest_route=/wp/v2/users"), f)
    assert "E" in h["endpoint"]


def test_query_route_other_query_not_matched():
    f = _fact("http://press.example.lab/?rest_route=/wp/v2/posts", "/?rest_route=/wp/v2/posts")
    _, h = c.independent_hits(_gt("/?rest_route=/wp/v2/users"), f)
    assert h["endpoint"] == {}


def test_query_placeholder():
    assert c.route_query_ok(c.query_rx("/x?p={id}"), "p=42")
    assert c.route_query_ok(c.query_rx("/x?p={id}"), "p=42&lang=en")      # khoa phu bi bo
    assert not c.route_query_ok(c.query_rx("/x?p={id}"), "other=1")
    assert c.query_rx("/x") is None
    assert not c.route_query_ok(None, "p=10")                              # '/?p=10' khong phai route '/'
    assert c.route_query_ok(None, "utm=1")
    assert c.route_query(("id=42")) == ""                                  # id khong dinh danh route (nhu harness)


def test_plain_route_unchanged():
    _, h = c.independent_hits(_gt("/api/{id}"), _fact("http://press.example.lab/api/7", "/api/7"))
    assert "E" in h["endpoint"]
