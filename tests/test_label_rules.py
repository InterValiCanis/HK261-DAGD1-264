"""Luat gan nhan muc 'unclassified' (scripts/p4_label_rules.py): tieu chi may kiem duoc, khong tu gan U1, CSV mu."""
import csv, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import p4_label_rules as LR  # noqa: E402


def _d(log=(), facts=(), causes=None, waf=False):
    hosts = [{"ip": "10.10.0.5", "waf": "crs" if waf else None,
              "vhosts": [{"fqdn": "shop.example.lab"}]}]
    um = {}
    for (t, v), c in (causes or {}).items():
        um.setdefault(t, {"items": []})["items"].append({"value": v, "cause": c})
    return {"m": {"dns": {"records": [{"name": "shop.example.lab", "ip": "10.10.0.5"},
                                      {"name": "db.example.lab", "ip": "10.10.0.6"}]}, "hosts": hosts},
            "log": [dict(e, decision="ok") for e in log], "lr": {"unreachable_main": um},
            "gt": {"facts": list(facts)}}


TECH = {"type": "technology", "value": "phpmyadmin", "attributes": {"services": ["10.10.0.6:8081/http"]}}
EP = {"type": "endpoint", "value": "https://shop.example.lab/admin",
      "attributes": {"origin": "https://shop.example.lab:443", "route": "/admin", "status": 200}}


def test_m3_tech_when_no_detecting_action_on_any_service():
    d = _d(log=[{"action": "tech_fingerprint", "target": "http://shop.example.lab:80"}], facts=[TECH])
    lab, tr = LR.label({"type": "technology", "value": "phpmyadmin"}, LR.Ctx(d, proxy=[]))
    assert lab == "M3" and tr[0]["rule"] == "M3_tech"


def test_tech_not_m3_when_fingerprint_ran_on_its_service():
    d = _d(log=[{"action": "tech_fingerprint", "target": "http://db.example.lab:8081"}], facts=[TECH])
    lab, _ = LR.label({"type": "technology", "value": "phpmyadmin"}, LR.Ctx(d, proxy=[]))
    assert lab is None                                  # chu ky khong khop du da chay -> nguoi phan


def test_m3_header_only_if_no_http_action_on_origin():
    v = "version_disclosure:http://db.example.lab:8081#header:server"
    f = {"type": "exposure", "value": v, "attributes": {"rule": "version_disclosure"}}
    d = _d(facts=[f])
    assert LR.label({"type": "exposure", "value": v}, LR.Ctx(d, proxy=[]))[0] == "M3"
    d = _d(log=[{"action": "http_probe", "target": "http://db.example.lab:8081"}], facts=[f])
    assert LR.label({"type": "exposure", "value": v}, LR.Ctx(d, proxy=[]))[0] is None


def test_u2_needs_q1_blocked_and_every_request_blocked():
    pr = [("shop.example.lab", 443, "/admin", 403, "t"), ("shop.example.lab", 443, "/admin", 429, "t")]
    d = _d(facts=[EP], causes={("endpoint", EP["value"]): "da_hoi_nhung_nhan_blocked"}, waf=True)
    assert LR.label({"type": "endpoint", "value": EP["value"]}, LR.Ctx(d, proxy=pr))[0] == "U2"
    # mot request khong bi chan -> khong U2
    pr2 = pr + [("shop.example.lab", 443, "/admin", 200, "t")]
    assert LR.label({"type": "endpoint", "value": EP["value"]}, LR.Ctx(d, proxy=pr2))[0] is None
    # 403 tren host KHONG co WAF -> khong phai van tay chan
    d2 = _d(facts=[EP], causes={("endpoint", EP["value"]): "da_hoi_nhung_nhan_blocked"}, waf=False)
    assert LR.label({"type": "endpoint", "value": EP["value"]}, LR.Ctx(d2, proxy=pr[:1]))[0] is None
    # khong request nao -> khong U2
    assert LR.label({"type": "endpoint", "value": EP["value"]}, LR.Ctx(d, proxy=[]))[0] is None


def test_u3_never_assigned_without_response_bodies():
    ep = dict(EP, value="https://shop.example.lab/api/{id}", attributes=dict(EP["attributes"], route="/api/{id}"))
    lab, tr = LR.label({"type": "endpoint", "value": ep["value"]}, LR.Ctx(_d(facts=[ep]), proxy=[]))
    assert lab is None and tr[0]["rule"] == "U3"


def test_no_rule_can_emit_u1():
    src = open(LR.__file__, encoding="utf-8").read()
    assert '"U1"' not in src.split("# ---------------------------------------------------------------- luat")[1] \
        .split("# ---------------------------------------------------------------- xuat CSV")[0]


def test_blind_csv_has_no_outcome_column_and_mixes_decoys(tmp_path):
    rev = [{"variant": "t01-s1", "fact_type": "endpoint", "value": f"u{i}"} for i in range(3)]
    dec = [{"variant": "t01-s1", "fact_type": "endpoint", "value": f"f{i}"} for i in range(3)]
    rows, key = LR.blind_mix(rev, dec)
    assert len(rows) == 6 and sorted(key.values()) == ["decoy"] * 3 + ["review"] * 3
    assert rows == sorted(rows, key=lambda r: r["review_id"])
    p = tmp_path / "x.csv"
    LR.write_csv(str(p), rows)
    hdr = next(csv.reader(open(p, encoding="utf-8")))
    assert hdr == LR.CSV_FIELDS
    assert not {h for h in hdr if any(w in h.lower() for w in ("hit", "miss", "found", "truot", "trung", "label",
                                                                  "cause", "attacker"))}
    assert LR.blind_mix(rev, dec)[0] == rows             # tat dinh
