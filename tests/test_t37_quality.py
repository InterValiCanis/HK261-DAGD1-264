"""TASK 37a mục 2: khóa request, đếm trùng và gán lần gọi (offline, dữ liệu dựng tay)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import t37_quality as Q  # noqa: E402


class FakeGt:
    def tier(self, k):
        return "main" if k[4] == "/a" else None


def row(a, **m):
    return {"action": a, "target": "x", "decision": "ok", "measure": m, "new_facts": []}


def test_http_key_sorts_query_and_resolves_default_port():
    k = Q.http_key("GET", "http", "A.lab", None, "/p?b=2&a=1")
    assert k == Q.http_key("GET", "http", "a.lab:80", None, "/p?a=1&b=2") == ("GET", "http", "a.lab", 80, "/p", "a=1&b=2")
    assert Q.http_key("GET", "https", "a.lab", None, "/p") != Q.http_key("GET", "https", "a.lab:8443", None, "/p")
    assert Q.http_key("GET", "http", "a.lab", None, "/p?a=1") != Q.http_key("GET", "http", "a.lab", None, "/p?a=2")


def test_duplicates_invalid_groups_and_budget_cut():
    h = lambda p: Q.http_key("GET", "http", "h.lab", None, p)
    log = [row("ct_log_query", http_proxy=0), row("dns_brute_small", dns_pkts=2), row("http_probe", http_proxy=2),
           row("cd_generic", http_proxy=3), dict(row("cd_api", http_proxy=9), decision="budget")]
    chk, out = Q.analyse(log, [h("/a"), h("/b"), h("/a"), h("/c"), h("/c")], [], [("a.lab", "A"), ("a.lab", "A")], FakeGt(),
                         {1000: 3, 10000: 10 ** 9})
    assert chk["exact"] and chk["http_proxy"] == [5, 5]
    full, cut = out[10000], out[1000]
    assert cut["n"] == {"dns": 2, "http": 2} and cut["dup"] == {"dns": 1}                  # chỉ 3 lần gọi đầu
    assert full["dup"] == {"dns": 1, "http": 2}                                          # /a lặp ở lần gọi khác, /c lặp trong lô
    assert full["http_by_group"] == {"other": 2, "wordlist": 3} and full["invalid"] == {"other": 1, "wordlist": 2}
    m = Q.metrics(full)
    assert m["dup_http"] == 0.4 and m["invalid_wordlist"] == 2 / 3 and m["dup_port"] is None


def test_mismatch_between_raw_log_and_policy_log_is_reported():
    chk, _ = Q.analyse([row("http_probe", http_proxy=1)], [], [], [], FakeGt(), {1000: 9})
    assert not chk["exact"] and chk["http_proxy"] == [0, 1]


def test_port_probe_keys_repeat_across_actions():
    log = [dict(row("ports_web", syn=2), target="10.0.0.1"), dict(row("ports_web", syn=2), target="10.0.0.1")]
    chk, out = Q.analyse(log, [], [], [], FakeGt(), {1: 9})
    assert chk["exact"] and out[1]["n"] == {"port": 4} and out[1]["dup"] == {"port": 2}
    sweep = dict(row("ip_sweep", syn=2 * len(Q.SWEEP_PORTS)), new_facts=[["ip", "10.0.0.9"]])
    keys, ok = Q.probes_of(sweep, "10.0.0.53")
    assert ok and {k[0] for k in keys} == {"10.0.0.9", "10.0.0.53"}
