"""33b-native: ánh xạ đầu ra Auto-Recon -> fact; hợp lệ của lượt native; đọc mốc giai đoạn khi công cụ in \\r."""
import os
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "range", "gen")]
import ar_map as A  # noqa: E402
import p33b_run as R  # noqa: E402

GROUPS = {"tech-detect": ("tech", ["tech"]), "swagger-api": ("exposure", ["swagger", "exposure"])}


def out(**kw):
    s = {"namesubdomain": "m.example.lab", "ips": ["10.10.0.9", "10.10.0.8:cloudflare"], "portsandservice": {
        "80": "Port:80/tcp State:open Service:http Version:nginx 1.25.3",
        "443": "Port:443/tcp State:open Service:ssl/http Version:Apache httpd 2.4",
        "53": "Port:53/tcp State:open Service:domain Version: ", "81": "Port:81/tcp State:filtered Service:http Version: "},
        "web": {"https://m.example.lab": {"technologydetails": {"Nginx:1.25.3": {}, "Juice Shop": {}}, "status": "200 OK",
                                          "link": ["http://m.example.lab:80/old?x=1", "http://other.test/a", "http://[bad"]}}}
    return {"example.lab": {"nsrecords": ["ns.example.lab."], "mxrecords": ["10 mx.other.test."], "subdomain": {"M.example.lab": s},
                            "vulnerability": {"m.example.lab": [
                                {"templateid": "tech-detect", "matchername": "grafana", "matched": "https://m.example.lab"},
                                {"templateid": "swagger-api", "matchername": "", "matched": "https://m.example.lab/docs/"}]}, **kw}}


def keys(fs, t):
    return {f["value"] for f in fs if f["type"] == t}


def test_mapping_by_type():
    f, n = A.to_facts(out(), "example.lab", GROUPS)
    assert keys(f, "domain_dns") == {"ns.example.lab", "m.example.lab"}
    assert keys(f, "ip") == {"10.10.0.9", "10.10.0.8"}
    assert keys(f, "service") == {"10.10.0.9:80/http", "10.10.0.9:443/https", "10.10.0.9:53/dns"}      # bỏ cổng filtered
    assert keys(f, "technology") == {"nginx", "juice-shop", "grafana"}
    assert keys(n, "technology") == {"nginx", "juice-shop", "grafana", "apache"}                        # thêm sản phẩm nmap
    assert keys(f, "endpoint") == {"https://m.example.lab/", "http://m.example.lab/old?x=1", "https://m.example.lab/docs"}
    assert keys(f, "exposure") == {"api_docs:https://m.example.lab/docs"}
    ep = next(x for x in f if x["value"].endswith("old?x=1"))
    assert ep["attrs"] == {"origin": "http://m.example.lab:80", "path": "/old?x=1"}


def test_template_outside_allowlist_is_reported():
    r = out(vulnerability={"h": [{"templateid": "CVE-2021-1", "matched": "https://m.example.lab/x"}]})
    assert A.off_allowlist(r, "example.lab", GROUPS) == ["CVE-2021-1"]
    assert not A.off_allowlist(out(), "example.lab", GROUPS)


def test_empty_output():
    assert A.to_facts({"example.lab": {"nsrecords": None, "mxrecords": None, "subdomain": {}, "vulnerability": {}}},
                      "example.lab", GROUPS) == ([], [])


def test_phases_with_carriage_return_and_repeats():
    t = ("2026-12-15T04:20:33.5Z \r[*] Domain OSINT Amass             : Start...\n"
         "2026-12-15T04:25:33.5Z \r[*] Domain OSINT Amass             : Finished successfully in 5m0s\n"
         "2026-12-15T04:26:33.5Z \r[*] Domain OSINT Amass             : Finished successfully in 5m0s\n")
    p = R.phases(R.stamped(t), [])
    assert [(x["phase"], x["event"]) for x in p] == [("Domain OSINT Amass", "start"), ("Domain OSINT Amass", "finished")]
    assert p[1]["t"] - p[0]["t"] == 300
    assert not R.phases(t.splitlines(), [])                 # cách cũ: không đọc được mốc nào


def chk(ok=True, out=True):
    return {"i_no_egress": {"ok": ok}, "v_budget_cut_and_output": {"output_written": out}}


def test_native_verdict():
    assert R.native_verdict(chk(), {"exhausted": False}, False, 0)[1]
    assert R.native_verdict(chk(out=False), {"exhausted": False}, True, 0)[1]          # hết giờ: lượt vẫn hợp lệ, ghi hết giờ
    for a in ((chk(ok=False), {}, False, 0), (chk(), {"exhausted": True}, False, 0), (chk(), {}, False, 3), (chk(), {}, False, None)):
        assert not R.native_verdict(*a)[1]


def test_unlimited_pacer_never_waits_or_cuts():
    from reconf.gate import legacy_gate as G
    p = G.Pacer(R.NATIVE_UNLIMITED, R.NATIVE_UNLIMITED)
    assert all(p.acquire(clock=lambda: 5.0, sleep=lambda s: (_ for _ in ()).throw(AssertionError))[1] for _ in range(20000))
