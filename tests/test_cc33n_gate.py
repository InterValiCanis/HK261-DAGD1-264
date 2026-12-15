import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import cc_33n_gate as N  # noqa: E402


def test_https_balance_counts_only_https_from_gate_ip():
    ip, me = "10.10.0.237", "10.10.250.5"
    rows = [{"decision": "allow", "unit": "http", "dst": ip, "dport": 443, "host": "a.example.lab"},
            {"decision": "allow", "unit": "http", "dst": ip, "dport": 80, "host": "a.example.lab"},
            {"decision": "allow", "unit": "http", "dst": "10.10.200.11", "dport": 443, "host": "crt.sh"},
            {"decision": "error", "unit": "flow", "dst": ip, "dport": 443}]
    lines = [json.dumps({"ClientHost": me, "RequestScheme": "https", "RequestHost": "a.example.lab"}),
             json.dumps({"ClientHost": me, "RequestScheme": "http", "RequestHost": "a.example.lab"}),
             json.dumps({"ClientHost": "10.10.250.7", "RequestScheme": "https", "RequestHost": "a.example.lab"})]
    g, s = N.https_balance(rows, lines, ip, [443], me)
    assert g == s == {"a.example.lab": 1}


def test_pages_rule_resend_ok_lost_page_not_ok():
    ip, me = "10.10.0.237", "10.10.250.5"
    G = lambda t: {"decision": "allow", "unit": "http", "dst": ip, "dport": 443, "host": "a.example.lab", "target": t}
    P = lambda t: json.dumps({"ClientHost": me, "RequestScheme": "https", "RequestHost": "a.example.lab", "RequestPath": t})
    paths = [f"/{i}" for i in range(400)]
    ok = N.pages([G(t) for t in paths + ["/%c0", "/7"]], [P(t) for t in paths + ["/%C0"]], ip, [443], me)
    assert ok["ok"] and ok["lost_pages"] == 0 and len(ok["resent"]) == 1                 # gửi lại 1 lần: 402 so với 401
    assert not N.pages([G(t) for t in paths], [P(t) for t in paths[:-1]], ip, [443], me)["ok"]          # mất 1 trang
    assert not N.pages([G(t) for t in paths + paths[:3]], [P(t) for t in paths], ip, [443], me)["ok"]    # lệch 0,74%
