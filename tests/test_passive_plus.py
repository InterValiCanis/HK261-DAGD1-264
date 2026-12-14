"""TASK 34a: dữ liệu + truy vấn của crt.sh / Wayback CDX / RDAP giả lập (v2+passive). Cấm đọc GT."""
import ast
import builtins
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "range", "gen")]

from v2 import generate as G, passive_plus as PP  # noqa: E402


def _ct(m):
    return [{"id": i, "issuer_name": "O=Range Lab, CN=Range Lab CA", "common_name": c["fqdn"], "dns_names": c["sans"],
             "name_value": "\n".join(c["sans"]), "serial_number": f"{1000 + i:x}",
             "not_before": "2026-12-01T00:00:00+00:00", "not_after": "2028-01-02T00:00:00+00:00",
             "entry_timestamp": "2026-12-01T00:00:00+00:00"} for i, c in enumerate(m["tls"]["certs"], 1)]


@pytest.fixture(scope="module", params=[("t01", 1), ("t02", 1), ("t04", 2)])
def lab(request):
    m = G.resolve(*request.param)
    return m, _ct(m), m.get("pdns")


def test_crtsh_fields_and_query(lab):
    m, ct, _ = lab
    rows = PP.crtsh_rows(ct)
    assert all(tuple(r) == PP.CRTSH_FIELDS for r in rows)
    q = PP.crtsh_query(rows, "%." + m["domain"])
    assert len(q) == len([e for e in ct if any(n.endswith("." + m["domain"]) for n in e["dns_names"])])
    assert PP.crtsh_query(rows, "%.other.lab") == []
    for r in rows:
        assert "T" in r["not_before"] and "+" not in r["not_before"] and "." in r["entry_timestamp"]


def test_cdx_autorecon_form(lab):
    m, ct, pdns = lab
    recs = PP.archive_records(m, ct, pdns)
    ctype, body = PP.cdx_query(recs, f"url={m['domain']}/*&output=json&collapse=urlkey")
    data = json.loads(body)
    assert ctype == "application/json" and data[0] == list(PP.CDX_FIELDS)
    assert all(len(r) == 7 and r[1] == PP.ARCHIVE_TS and "://" + m["domain"] in r[2] for r in data[1:])
    assert {r[2].split(m["domain"], 1)[1].split("/", 1)[-1] for r in data[1:]} == {"", "robots.txt", "sitemap.xml"}


def test_cdx_subfinder_and_waybackurls_forms(lab):
    m, ct, pdns = lab
    recs = PP.archive_records(m, ct, pdns)
    _, txt = PP.cdx_query(recs, f"url=*.{m['domain']}/*&output=txt&fl=original&collapse=urlkey")
    lines = txt.splitlines()
    assert lines and all(" " not in x and x.startswith("http") for x in lines)
    assert len(lines) == len({r["urlkey"] for r in recs})          # collapse=urlkey (SURT bỏ www)
    _, js = PP.cdx_query(recs, f"url=*.{m['domain']}/*&output=json&fl=timestamp,original&collapse=urlkey")
    d = json.loads(js)
    assert d[0] == ["timestamp", "original"] and len(d) == len({r["urlkey"] for r in recs}) + 1
    assert PP.cdx_query(recs, "url=*.other.lab/*&output=json")[1] == "[]"


def test_archive_names_only_already_public(lab):
    m, ct, pdns = lab
    public = {m["domain"]} | {n for e in ct for n in e["dns_names"]} | {r["name"] for r in (pdns or {}).get("records", [])}
    hosts = {r["original"].split("://", 1)[1].split("/", 1)[0].split(":", 1)[0] for r in PP.archive_records(m, ct, pdns)}
    assert hosts <= public
    paths = {"/" + r["original"].split("://", 1)[1].split("/", 1)[1] for r in PP.archive_records(m, ct, pdns)}
    assert paths <= set(PP.ARCHIVE_PATHS)


def test_dataset_reads_no_file(lab, monkeypatch):
    """Cấm đọc GT: hàm sinh thuần, không mở tệp nào (GT chỉ có thể đến từ tệp gt*.json / oracle)."""
    m, ct, pdns = lab

    def boom(*a, **k):
        raise AssertionError(f"passive_plus không được mở tệp: {a[:1]}")
    monkeypatch.setattr(builtins, "open", boom)
    d = PP.dataset(m, ct, pdns)
    assert d["cdx"] and d["rdap_domain"]["ldhName"] == m["domain"]


def test_module_imports_no_gt():
    src = open(os.path.join(ROOT, "range", "gen", "v2", "passive_plus.py"), encoding="utf-8").read()
    mods = set()
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Import):
            mods |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            mods.add(n.module or "")
    assert mods <= {"ipaddress", "urllib.parse", "json"}, mods
    low = src.lower()
    assert "gt.json" not in low and "groundtruth" not in low and "gt_v3" not in low


def test_rdap(lab):
    m, _, _ = lab
    d = PP.rdap_domain(m, m["domain"].upper() + ".")
    assert d["objectClassName"] == "domain" and "rdap_level_0" in d["rdapConformance"]
    assert PP.rdap_domain(m, "evil.com") is None
    import ipaddress
    net = ipaddress.ip_network(m["network"]["target_cidr"])
    ip = PP.rdap_ip(m, str(net.network_address + 5))
    assert ip["objectClassName"] == "ip network" and ip["startAddress"] == str(net.network_address)
    assert PP.rdap_ip(m, "8.8.8.8") is None and PP.rdap_ip(m, "x") is None


def test_surt():
    assert PP.surt("http://www.Example.lab/robots.txt") == "lab,example)/robots.txt"
    assert PP.surt("http://a.example.lab:3000/") == "lab,example,a:3000)/"


def test_server_routes(tmp_path, monkeypatch):
    """Máy chủ giả lập (stdlib) trên localhost: định tuyến theo Host, log mỗi yêu cầu."""
    import http.client
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    sys.path.insert(0, os.path.join(ROOT, "range", "gen", "v2"))
    import passive_plus_server as S
    m = G.resolve("t01", 1)
    ct = _ct(m)
    S.DATA.clear()
    S.DATA.update(PP.dataset(m, ct, m.get("pdns")))
    S.LOG_PATH = str(tmp_path / "access.jsonl")
    srv = S.serve(0)
    port = srv.server_address[1]

    def get(host, path):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", path, headers={"Host": host})
        r = c.getresponse()
        return r.status, r.getheader("Content-Type"), r.read().decode()
    try:
        st, ct_, body = get("crt.sh", "/?q=%25.example.lab&output=json")
        assert st == 200 and ct_ == "application/json" and all(set(r) == set(PP.CRTSH_FIELDS) for r in json.loads(body))
        st, _, body = get("web.archive.org", "/cdx/search/cdx?url=example.lab/*&output=json&collapse=urlkey")
        assert st == 200 and json.loads(body)[0] == list(PP.CDX_FIELDS)
        st, ct_, body = get("rdap.passive.lab", "/domain/example.lab")
        assert st == 200 and ct_ == "application/rdap+json" and json.loads(body)["ldhName"] == "example.lab"
        assert get("rdap.passive.lab", "/ip/10.10.0.7")[0] == 200
        assert get("rdap.passive.lab", "/domain/evil.com")[0] == 404
        assert get("evil.com", "/")[0] == 404
    finally:
        srv.shutdown()
    log = [json.loads(x) for x in open(tmp_path / "access.jsonl", encoding="utf-8")]
    assert len(log) == 6 and {x["host"] for x in log} == {"crt.sh", "web.archive.org", "rdap.passive.lab", "evil.com"}


def test_build_passive_plus_keeps_manifest(tmp_path):
    """build(..., passive_plus=True): manifest byte-y hệt; chỉ thêm passive_plus/, vùng DNS, 1 service compose."""
    import yaml
    a, ma, ha = G.build("t01", 1, out=str(tmp_path / "a"), et_open=False)
    b, mb, hb = G.build("t01", 1, out=str(tmp_path / "b"), et_open=False, passive_plus=True)
    assert ha == hb and ma == mb
    rd = lambda d, f: open(os.path.join(d, f), "rb").read()  # noqa: E731
    assert rd(a, "resolved_manifest.json") == rd(b, "resolved_manifest.json")
    assert rd(a, "roe.json") == rd(b, "roe.json")
    ca, cb = (yaml.safe_load(open(os.path.join(d, "docker-compose.yml"))) for d in (a, b))
    extra = set(cb["services"]) - set(ca["services"])
    assert extra == {"v2_passive_plus"} and set(ca["services"]) <= set(cb["services"])
    for k in ca["services"]:
        if k != "dns":
            assert ca["services"][k]["image"] == cb["services"][k]["image"]
    pp = cb["services"]["v2_passive_plus"]
    assert pp["image"] == __import__("reconf.lib.runner", fromlist=["PYIMG"]).PYIMG
    assert "NET_RAW" in pp["cap_drop"] and "ports" not in pp
    import ipaddress
    ip = ipaddress.ip_address(list(pp["networks"].values())[0]["ipv4_address"])
    assert ip not in ipaddress.ip_network(ma["network"]["target_cidr"])
    files = {"data.json", "passive_plus.py", "passive_plus_server.py", "pp.crt", "pp.key", "lab-ca.crt",
             "pp_manifest.json"}
    assert set(os.listdir(os.path.join(b, "passive_plus"))) == files
    zb = rd(b, "dns/Corefile").decode()
    assert "crt.sh:53" in zb and "web.archive.org:53" in zb and "crt.sh" not in rd(a, "dns/Corefile").decode()


def test_add_myaddr_only_when_called(tmp_path):
    """33b hướng A: vùng o-o.myaddr.l.google.com TXT = IP client, chỉ khi gọi add_myaddr; idempotent; manifest không đổi."""
    from v2 import passive_plus_build as PPB
    d = tmp_path / "dns"
    d.mkdir()
    (d / "Corefile").write_text(". {\n    log\n}\n", encoding="utf-8")
    m = {"dns": {"ip": "10.10.0.53"}}
    r = PPB.add_myaddr(str(tmp_path), m, "10.10.250.5")
    PPB.add_myaddr(str(tmp_path), m, "10.10.250.5")
    cf = (d / "Corefile").read_text(encoding="utf-8")
    assert cf.count("o-o.myaddr.l.google.com:53 {") == 1
    zone = (d / "o-o.myaddr.l.google.com.zone").read_text(encoding="utf-8")
    assert '@ IN TXT "10.10.250.5"' in zone and "$ORIGIN o-o.myaddr.l.google.com." in zone
    assert r["txt"] == "10.10.250.5" and m == {"dns": {"ip": "10.10.0.53"}}
