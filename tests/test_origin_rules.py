"""Trung tinh theo origin (bo cham): alias_origin (bang dinh tuyen co dac quyen) va verified_unlisted.
Khong can docker: GT gia lap tu manifest t02 s1 (nginx, wildcard)."""
from v2 import generate as g
from v2.gt import routes as R
from reconf.lib import score as SC


def _gt():
    m = g.resolve("t02", 1)
    rt = R.routing_table(m)
    wp = "https://journal.example.lab:443"
    gt = {"facts": [{"type": "endpoint", "value": wp + "/wp-login.php", "source": "route_manifest",
                     "attributes": {"origin": wp, "route": "/wp-login.php"}},
                    {"type": "domain_dns", "value": "journal.example.lab", "source": "construction", "attributes": {}}],
          "routing": rt}
    return m, rt, gt, wp


def _ep(origin, path, status=200):
    return {("endpoint", origin + path): {"attrs": {"origin": origin, "path": path, "status": status}}}


def test_routing_table_nginx_default_and_direct_ip():
    m, rt, _, wp = _gt()
    assert R.alias_of(rt, "https://10.10.0.220:443") == wp                       # IP literal -> khoi dau tien cong 443
    assert R.alias_of(rt, "https://whatever.example.lab:443") == wp              # wildcard -> vhost mac dinh
    assert R.alias_of(rt, "http://10.10.0.220:443") is None                      # http vao cong ssl -> khong toi app
    assert R.alias_of(rt, "http://10.10.0.220:80") is None                       # cong 80: trang tinh mac dinh nginx
    assert R.alias_of(rt, wp) is None                                            # origin khai bao: khong la bi danh
    assert R.alias_of(rt, "http://10.10.0.68:8081") == "http://db-admin.example.lab:8081"   # IP cua host truc tiep
    assert R.alias_of(rt, "http://ghost.other.lab:8080") is None                 # ngoai domain / khong phan giai


def test_alias_origin_neutral_only_when_path_has_evidence_on_declared_origin():
    _, _, gt, wp = _gt()
    facts = {}
    facts.update(_ep("https://10.10.0.220:443", "/wp-login.php"))               # khop GT tren origin khai bao
    facts.update(_ep("https://10.10.0.220:443", "/khong-ton-tai-123"))          # khong bang chung -> FP
    facts.update(_ep(wp, "/wp-login.php"))                                       # TP that
    r = SC.recall(gt, facts)[0]
    e = r["per_type"]["endpoint"]
    assert e["found"] == 1 and e["neutral"] == 1 and e["fp"] == 1
    assert r["neutral_by_rule"].get("endpoint:alias_origin") == 1


def test_alias_never_adds_tp():
    _, _, gt, _ = _gt()
    r = SC.recall(gt, _ep("https://10.10.0.220:443", "/wp-login.php"))[0]
    assert r["per_type"]["endpoint"]["found"] == 0 and r["per_type"]["endpoint"]["neutral"] == 1


def test_verified_unlisted_neutral_and_independent_of_gt_size():
    _, _, gt, wp = _gt()
    facts = _ep(wp, "/wp-admin/options.php")
    r0 = SC.recall(gt, facts)[0]
    r1 = SC.recall(gt, facts, verified=[(wp, "/wp-admin/options.php")])[0]
    assert r0["per_type"]["endpoint"]["fp"] == 1 and r1["per_type"]["endpoint"]["fp"] == 0
    assert r1["per_type"]["endpoint"]["neutral"] == 1 and r1["per_type"]["endpoint"]["total"] == r0["per_type"]["endpoint"]["total"]
    # bi danh cua duong dan verified tren origin khai bao cung trung tinh
    r2 = SC.recall(gt, _ep("https://10.10.0.220:443", "/wp-admin/options.php"), verified=[(wp, "/wp-admin/options.php")])[0]
    assert r2["neutral_by_rule"].get("endpoint:alias_origin") == 1


def test_rules_off_keeps_round0_semantics():
    _, _, gt, _ = _gt()
    r = SC.recall(gt, _ep("https://10.10.0.220:443", "/wp-login.php"), rules=False)[0]
    assert r["per_type"]["endpoint"]["fp"] == 1
