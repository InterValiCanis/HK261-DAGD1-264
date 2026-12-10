"""Q1: oracle GT va bo cham/chuyen dau ra cong cu thanh fact dung CUNG MOT ham phan loai -> nhan giong het tren fixture."""
import pytest

import reconf.classify as C
from reconf.lib import library as L
from v2.gt import adjudicate as A

ORIGIN = "http://shop.example.lab:80"
SPA = {"status": 200, "body_sha256": "spa", "body_head": "<html>spa</html>", "headers": {}}
FP = C.fingerprint([(ORIGIN + "/nx-1", "nx-1", SPA), (ORIGIN + "/nx-2.html", "nx-2", SPA)])
CRS = {"status": 403, "headers": {"access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS"},
       "body_head": "<title>403 Forbidden</title><center>nginx</center>"}
FIXTURES = [
    ("/", SPA), ("/admin", SPA), ("/api/Products", {"status": 200, "body_sha256": "x", "headers": {}}),
    ("/rest/user", {"status": 401, "headers": {}}), ("/nope", {"status": 404}), ("/x.bak", CRS),
    ("/burst", {"status": 429}), ("/err", {"status": 500, "body_sha256": "e"}), ("/bad", {"status": 400}),
    ("/dead", {"status": None}), ("/login", {"status": 302, "location": "/login/"}),
    ("/out", {"status": 301, "location": "https://shop.example.lab/out"}),
]


def test_same_function_object():
    assert A.classify is C.classify and L.classify is C.classify


@pytest.mark.parametrize("path,resp", FIXTURES)
def test_oracle_and_scorer_same_label(path, resp):
    oracle = A.classify(resp, ORIGIN + path, FP)
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    st.fps[ORIGIN] = FP
    scorer = L.record_http(st, "cd_generic", ORIGIN, path, resp)
    assert tuple(oracle) == tuple(scorer)
    assert st.seen[(ORIGIN, path)] == C.policy_label(oracle)      # policy: relaxed_exists -> 'error' (nhu cu)
    is_ep = ("endpoint", "http://shop.example.lab" + (path if path != "/" else "/")) in st.facts or \
        any(t == "endpoint" for t, _ in st.facts)
    assert is_ep == (oracle.label == "exists")          # chi nhan 'exists' moi thanh fact endpoint (policy thay)
    assert bool(st.relaxed_facts) == (oracle.label == "relaxed_exists")   # relaxed: chi bo cham thay


def test_labels_closed_set():
    for path, resp in FIXTURES:
        assert A.classify(resp, ORIGIN + path, FP).label in C.LABELS
