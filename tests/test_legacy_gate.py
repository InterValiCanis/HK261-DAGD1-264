"""TASK 34c — test offline cho cổng công cụ tiền nhiệm (không chạy lab, không mạng)."""
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]

from reconf.gate import legacy_gate as G  # noqa: E402
from reconf.gateway.audit import AuditLog  # noqa: E402

ROE = {"allow_cidrs": ["10.10.0.0/24"], "allow_domains": ["example.lab"], "resolver": "10.10.0.53",
       "passive_sources": ["ct.passive.lab", "pdns.passive.lab"], "network": "range_net"}


def cfg():
    return G.GateConfig(ROE, "10.20.0.0/24", passive_ips=("10.10.200.11",))


def test_decide_roe():
    c = cfg()
    assert G.decide(c, "tcp", "10.10.0.208", 3000) == ("allow", "allow_cidrs")
    assert G.decide(c, "udp", "10.10.0.53", 53) == ("allow", "dns_lab")
    assert G.decide(c, "tcp", "10.10.200.11", 443) == ("allow", "passive_source")
    assert G.decide(c, "tcp", "140.82.112.3", 443) == ("deny", "outside_roe")
    assert G.decide(c, "udp", "8.8.8.8", 53) == ("deny", "dns_outside_lab")     # nếu thoát DNAT vẫn bị chặn
    assert G.decide(c, "tcp", "10.10.1.5", 80) == ("deny", "outside_roe")


def test_rules_static():
    r = G.iptables_rules(cfg())
    assert G.static_checks(r) == []
    for ip in G.HARDCODED_RESOLVERS:
        assert f"-d {ip}/32 -p udp --dport 53 -j DNAT --to-destination 10.10.0.53:53" in r
        assert f"-d {ip}/32 -p udp --dport 53 -j NFLOG --nflog-group 1 --nflog-prefix redirect" in r
    # log redirect đứng TRƯỚC DNAT tương ứng
    ls = r.splitlines()
    i_log = ls.index(next(x for x in ls if "8.8.8.8/32 -p udp" in x and "redirect" in x))
    i_dnat = ls.index(next(x for x in ls if "8.8.8.8/32 -p udp" in x and "DNAT" in x))
    assert i_log < i_dnat
    # BUDGET đứng trước mọi NFQUEUE/ACCEPT chiều đi
    out = [x for x in ls if x.startswith("-A FORWARD -i eth0 -o eth1")]
    assert out[0].endswith("-j BUDGET")


def test_static_checks_catch_bad_rules():
    bad = G.iptables_rules(cfg()).replace(":FORWARD DROP", ":FORWARD ACCEPT") + "-A FORWARD -i eth0 -j ACCEPT\n"
    errs = G.static_checks(bad)
    assert any("FORWARD DROP" in e for e in errs) and any("vô điều kiện" in e for e in errs)


def test_budget_rules_reject_fast():
    cmds = [" ".join(c) for c in G.budget_rules(cfg())]
    assert cmds[0] == "iptables -F BUDGET"
    assert any("budget_exhausted" in c for c in cmds)
    assert any("tcp-reset" in c for c in cmds) and any("icmp-port-unreachable" in c for c in cmds)


def test_window_limiter_rate_never_exceeds_41():
    rnd = random.Random(7)
    tb = G.WindowLimiter(40)
    now, sent = 0.0, []
    for _ in range(3000):
        now += rnd.choice([0.0, 0.0, 0.001, 0.01, 0.2])            # cụm dồn dập + nghỉ
        sent.append(tb.reserve(max(now, sent[-1] if sent else 0.0)))
    assert G.max_in_window(sent) <= 41
    assert all(b >= a for a, b in zip(sent, sent[1:]))              # giữ chậm, không đảo thứ tự, không bỏ


def test_window_limiter_burst_spreads():
    lim = G.WindowLimiter(40)
    out = [lim.reserve(0.0) for _ in range(120)]
    assert out[:40] == [0.0] * 40 and out[40] == 1.0 and out[80] == 2.0 and G.max_in_window(out) <= 41


def test_window_limiter_no_delay_when_slow():
    tb = G.WindowLimiter(40)
    ts = [i * 0.1 for i in range(100)]
    assert [round(tb.reserve(t), 6) for t in ts] == [round(t, 6) for t in ts]


def test_budget_cut():
    b = G.Budget(3)
    assert [b.admit(t) for t in (1.0, 2.0, 3.0, 4.0)] == [True, True, True, False]
    assert b.exhausted and b.t_cut == 3.0 and b.spent == 3


def test_decision_log_hash_chain(tmp_path):
    a = AuditLog(str(tmp_path / "gate_audit.jsonl"))
    G.log_decision(a, 1.5, "allow", "allow_cidrs", "tcp", "10.10.0.208", 3000, "flow", 1)
    G.log_decision(a, 1.6, "deny", "outside_roe", "tcp", "1.2.3.4", 443, "flow", 2)
    G.log_decision(a, 1.7, "redirect", "hardcoded_dns", "udp", "8.8.8.8", 53, "dns", 3)
    assert a.verify()
    p = tmp_path / "gate_audit.jsonl"
    p.write_text(p.read_text(encoding="utf-8").replace("outside_roe", "allow_cidrs"), encoding="utf-8")
    assert not a.verify()


def test_merge_units_no_double_count():
    http = [(1.0, 40001, "10.10.0.208", 443), (1.1, 40001, "10.10.0.208", 443)]
    dns = [0.5, 0.6]
    flows = [(0.9, 40001, "10.10.0.208", 443, "tcp"),               # luồng mang HTTP -> không tính
             (2.0, 40002, "10.10.0.208", 22, "tcp")]                # probe
    u = G.merge_units(http, dns, flows)
    assert [k for _, k in u] == ["dns", "dns", "http", "http", "probe"]
    assert G.t_at(u, 3) == 1.0 and G.t_at(u, 6) is None


def test_fact_time_rules():
    ev = {"dns_ok": {"www.example.lab": 5.0}, "ct_seen": {"www.example.lab": 2.0, "api.example.lab": 3.0},
          "a_ok": {"www.example.lab": 6.0}, "a_of": {"10.10.0.208": ["www.example.lab"]},
          "synack": {"10.10.0.208:3000": 7.0},
          "url_ok": {"http://10.10.0.208:3000/admin": 9.0, "http://10.10.0.208:3000/": 8.0},
          "origin_first": {"http://10.10.0.208:3000": 8.0}}
    F = [{"type": "domain_dns", "value": "www.example.lab"},
         {"type": "domain_dns", "value": "api.example.lab"},
         {"type": "ip", "value": "10.10.0.208"},
         {"type": "service", "value": "10.10.0.208:3000/http"},
         {"type": "exposure", "value": "admin_login:http://10.10.0.208:3000/admin",
          "attrs": {"origin": "http://10.10.0.208:3000", "path": "/admin"}},
         {"type": "technology", "value": "grafana", "attrs": {"origin": "http://10.10.0.208:3000"}},
         {"type": "endpoint", "value": "http://10.10.0.208:3000/nope"}]
    ts = [G.fact_time(f, ev) for f in F]
    assert ts == [2.0, 3.0, 6.0, 7.0, 9.0, 8.0, None]
    assert [f["value"] for f in G.facts_at(F, ts, 6.0, 10.0)] == ["www.example.lab", "api.example.lab", "10.10.0.208"]
    assert len(G.facts_at(F, ts, None, 10.0)) == len(F)
    ok, un = G.attribution_ok(ts)
    assert ok and un == 1
    assert G.attribution_ok([None, None, 1.0])[0] is False


def test_shared_ns_rules_owner_scoped():
    c = cfg()
    ep = {("10.10.0.237", 443): {}, ("10.10.0.208", 3000): {}}
    r = G.shared_ns_rules(c, ep)
    tool_lines = [x for x in r.splitlines() if x.startswith("-A OUTPUT")]
    assert all("--uid-owner 1000" in x for x in tool_lines)                       # chỉ lưu lượng của công cụ
    assert "DNAT" not in r                                                       # 21:05: không còn DNAT DNS cứng
    assert "-A TOOL -o lo -d 8.8.8.8/32 -p udp --dport 53 -j ACCEPT" in r            # -> bộ chuyển tiếp trên lo
    assert "-d 10.10.0.237/32 -p tcp --dport 443 -j REDIRECT --to-ports 15001" in r
    ls = r.splitlines()
    tool = [x for x in ls if x.startswith("-A TOOL")]
    assert tool[-1].endswith("REJECT --reject-with icmp-port-unreachable")      # mặc định từ chối
    i_est = ls.index("-A TOOL -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
    assert ls.index("-A TOOL -j BUDGET") < i_est
    assert ls.index("-A TOOL -m mark --mark 1 -j REJECT --reject-with icmp-port-unreachable") < i_est
    i_ret = ls.index("-A OUTPUT -m owner --uid-owner 1000 -d 10.10.0.237/32 -p tcp --dport 443 -j RETURN")
    i_q = ls.index("-A OUTPUT -m owner --uid-owner 1000 -m conntrack --ctstate NEW -j NFQUEUE --queue-num 0")
    assert i_ret < i_q                                                            # web không bị queue L3


def test_parse_ipv4():
    import socket
    ip = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]) + socket.inet_aton("10.10.250.5") + socket.inet_aton("8.8.8.8")
    tcp = (40000).to_bytes(2, "big") + (53).to_bytes(2, "big") + bytes(9) + bytes([0x02]) + bytes(6)
    assert G.parse_ipv4(ip + tcp) == ("tcp", "10.10.250.5", "8.8.8.8", 40000, 53, 0x02)


def test_pacer_shared_threads_and_exhaust():
    import threading
    fired = []
    p = G.Pacer(40, b_max=100, on_exhausted=fired.append)
    out = []
    def worker():
        for _ in range(60):
            out.append(p.take(0.0))
    ts = [threading.Thread(target=worker) for _ in range(3)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    ok = [t for t, a, _ in out if a]
    assert len(ok) == 100 and sum(1 for _, a, _ in out if not a) == 80
    assert G.max_in_window(ok) <= 41 and len(fired) == 1 and p.budget.exhausted


def test_chainlog_compatible_with_auditlog(tmp_path):
    path = str(tmp_path / "g.jsonl")
    c = G.ChainLog(path)
    for i in range(50):
        G.log_decision(c, i, "allow", "x", "tcp", "10.10.0.1", 80, "flow", i + 1)
    c.close()
    a = AuditLog(path)
    assert a.verify() and sum(1 for _ in a._records()) == 50
    c2 = G.ChainLog(path)                               # mở lại: nối tiếp chuỗi
    G.log_decision(c2, 99, "deny", "y", "udp", "8.8.8.8", 53, "dns", 51)
    c2.close()
    assert AuditLog(path).verify()


# ---------------------------------------------------------------- sửa đổi 14/12 21:05 (sau thử 2): tái hiện 2 lỗi
# Bộ luật CŨ (supp32-prep 030f426, dùng ở thử 2) — giữ nguyên văn phần chain TOOL để tái hiện lỗi (a).
OLD_TOOL = """-A BUDGET -j RETURN
-A TOOL -o lo -p tcp --dport 15001 -j ACCEPT
-A TOOL -o lo -j REJECT
-A TOOL -j BUDGET
-A TOOL -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TOOL -m mark --mark 1 -p tcp -j REJECT --reject-with tcp-reset
-A TOOL -m mark --mark 1 -j REJECT --reject-with icmp-port-unreachable
-A TOOL -m mark --mark 2 -j ACCEPT
-A TOOL -j REJECT --reject-with icmp-port-unreachable
"""
BUDGET_CUT = ["-A BUDGET -p tcp -j REJECT --reject-with tcp-reset",
              "-A BUDGET -j REJECT --reject-with icmp-port-unreachable"]


def _burst(rules, budget_rules_after):
    """Mô phỏng giây cắt của thử 2: hàng gói DNS UDP (luồng đã có trả lời = ESTABLISHED) xếp chờ NFQUEUE, công cụ bắn
    nhanh hơn nhịp. Mỗi gói qua Pacer (40/s, B nhỏ) -> nhãn allow/deny -> chain filter. Luật BUDGET chỉ có hiệu lực sau
    budget_rules_after gói kể từ lúc cạn (mô phỏng độ trễ nạp iptables). -> thời điểm các gói RA DÂY."""
    p = G.Pacer(40, b_max=100)
    wire, cut_seen, k = [], None, 0
    now = 0.0
    for i in range(2000):                                  # 2000 gói trong 4 s (500/s), nhanh hơn nhịp
        now = i * 0.002
        t, ok, spent = p.take(now)
        mark = G.MARK_ALLOW if ok else G.MARK_DENY
        if not ok and cut_seen is None:
            cut_seen = now
        extra = None
        if cut_seen is not None:
            k += 1
            if k > budget_rules_after:
                extra = {"BUDGET": BUDGET_CUT}
        pkt = {"o": "eth0", "d": "10.10.0.53", "p": "udp", "dport": 53, "mark": mark, "ct": "ESTABLISHED"}
        if G.chain_verdict(rules, pkt, extra=extra) == "ACCEPT":
            wire.append((t if ok else now, ok))
    return wire, cut_seen


def test_a_old_rules_leak_at_budget_cut_reproduced():
    """Lỗi (a) thử 2: gói bị từ chối (nhãn DENY) của luồng UDP đã có trả lời lọt qua ESTABLISHED trước khi BUDGET nạp."""
    wire, cut = _burst(OLD_TOOL, budget_rules_after=500)
    assert len(wire) > 100 and any(not ok for _, ok in wire)        # gói bị từ chối vẫn ra dây, quá B_max
    assert G.max_in_window([t for t, _ in wire]) > 41               # vượt nhịp ở giây cắt (thử 2: 549)


def test_a_new_rules_no_leak_at_budget_cut():
    c = cfg()
    rules = G.shared_ns_rules(c, {("10.10.0.237", 443): {}})
    for delay in (0, 1, 500, 10 ** 6):                   # kể cả BUDGET KHÔNG bao giờ nạp được
        wire, cut = _burst(rules, budget_rules_after=delay)
        assert len(wire) == 100 and all(ok for _, ok in wire)       # đúng B_max; 0 gói bị từ chối ra dây
        assert G.max_in_window([t for t, _ in wire]) <= 40          # ≤ 40 kể cả giây cắt


def test_b_hardcoded_resolver_never_on_bridge():
    """Lỗi (b) thử 2: gói tới 8.8.x không được DNAT đi lên bridge. Luật mới: không DNAT; tới lo -> bộ chuyển tiếp;
    nếu vì bất kỳ lý do gì gói tới IP cứng đi ra eth0 (kể cả nhãn ALLOW, ESTABLISHED) -> REJECT."""
    c = cfg()
    r = G.shared_ns_rules(c, {})
    assert "DNAT" not in r
    for ip in G.HARDCODED_RESOLVERS:
        for mark in (0, G.MARK_ALLOW, G.MARK_DENY):
            for ct in ("NEW", "ESTABLISHED"):
                pkt = {"o": "eth0", "d": ip, "p": "udp", "dport": 53, "mark": mark, "ct": ct}
                assert G.chain_verdict(r, pkt) == "REJECT"
        assert G.chain_verdict(r, {"o": "lo", "d": ip, "p": "udp", "dport": 53, "ct": "NEW"}) == "ACCEPT"
        assert G.chain_verdict(r, {"o": "lo", "d": ip, "p": "tcp", "dport": 53, "ct": "NEW"}) == "ACCEPT"
    # cổng khác trên lo vẫn bị chặn; proxy L7 vẫn mở
    assert G.chain_verdict(r, {"o": "lo", "d": "8.8.8.8", "p": "tcp", "dport": 80}) == "REJECT"
    assert G.chain_verdict(r, {"o": "lo", "d": "127.0.0.1", "p": "tcp", "dport": 15001}) == "ACCEPT"


# ---------------------------------------------------------------- sửa đổi 15/12 (sau kiểm thành phần hỏng 03:40)
# Độ trễ đặt chỗ -> lên dây đo được ở phần (a) lần hỏng: (gói đầu cụm, gói cuối cụm) so với slot, tính bằng giây.
LAG_0340 = [(0.0010, 0.0022), (0.0059, 0.0234), (0.0038, 0.0052), (0.0037, 0.0048), (0.0039, 0.0120)]


def _wire(guard):
    p = G.Pacer(40, b_max=200, guard=guard)
    slots = [p.take(i * 12.4e-3 / 40 if i < 40 else 12.4e-3)[0] for i in range(200)]
    out = []
    for i, t in enumerate(slots):
        a, b = LAG_0340[i // 40]
        out.append(t + a + (b - a) * (i % 40) / 39)
    return slots, out


def test_rate_old_window_exceeds_on_wire_reproduced():
    slots, wire = _wire(0.0)
    assert G.max_in_window(slots) == 40 and G.max_in_window(wire) > 41     # đúng nhịp ở slot, sai trên dây


def test_rate_guard_holds_on_wire():
    _, wire = _wire(G.GUARD_S)
    assert G.max_in_window(wire) <= 40


def _web_pkt():                 # sau REDIRECT: đích 127.0.0.1:15001 nhưng -o vẫn là eth0 (kernel thật: cc33b_redirect.py)
    return {"o": "eth0", "d": "127.0.0.1", "p": "tcp", "dport": 15001, "ct": "NEW"}


def test_web_redirect_old_rejected_new_accepted():
    new = G.shared_ns_rules(cfg(), {("10.10.0.237", 443): {}})
    assert G.chain_verdict(OLD_TOOL, _web_pkt()) == "REJECT"
    assert G.chain_verdict(new, _web_pkt()) == "ACCEPT"
    assert G.chain_verdict(new, _web_pkt(), extra={"BUDGET": BUDGET_CUT}) == "ACCEPT"     # proxy tự từ chối request
    assert G.chain_verdict(new, {**_web_pkt(), "dport": 22}) == "REJECT"


def test_admitted_packet_survives_cut_others_do_not():
    new = G.shared_ns_rules(cfg(), {})
    pkt = {"o": "eth0", "d": "10.10.0.53", "p": "udp", "dport": 53, "ct": "ESTABLISHED"}
    cut = {"BUDGET": BUDGET_CUT}
    assert G.chain_verdict(OLD_TOOL, {**pkt, "mark": G.MARK_ALLOW}, extra=cut) == "REJECT"   # tái hiện 199/200
    assert G.chain_verdict(new, {**pkt, "mark": G.MARK_ALLOW}, extra=cut) == "ACCEPT"
    for mark in (0, G.MARK_DENY):
        assert G.chain_verdict(new, {**pkt, "mark": mark}, extra=cut) == "REJECT"


def test_raw_syn_bypasses_proxy_but_not_gate():
    """33b-native bộ 2: SYN thô 44 byte của nmap tới endpoint web đi NFQUEUE (log + phạm vi), không REDIRECT; connect() vẫn qua proxy."""
    ep = {("10.10.0.237", 443): {}}
    assert "--length 44" not in G.shared_ns_rules(cfg(), ep)                        # chế độ có ngân sách: không đổi
    ls = G.shared_ns_rules(cfg(), ep, raw_syn=True).splitlines()
    nat = ls.index("*nat")
    pre = "-A OUTPUT -m owner --uid-owner 1000 -d 10.10.0.237/32 -p tcp --dport 443 "
    q, ret = ls.index(pre + "--syn -m length --length 44 -j NFQUEUE --queue-num 0"), ls.index(pre + "-j RETURN")
    acc, red = ls.index(pre + "--syn -m length --length 44 -j ACCEPT"), ls.index(pre + "-j REDIRECT --to-ports 15001")
    assert q < ret < nat < acc < red
