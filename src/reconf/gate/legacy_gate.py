"""TASK 34c — cổng mạng L3 cho công cụ tiền nhiệm (Auto-Recon, TASK 33b), phần THUẦN (không IO mạng, test offline).

Kiến trúc (đặc tả notes/spec_33b_c_d.md, SV duyệt (a)–(d) 14/12 ~11:15):
  container công cụ ── legacy_net (--internal) ── [cổng: 2 giao diện, ip_forward, iptables + NFQUEUE] ── range_net (lab)
  - FORWARD mặc định DROP; mọi luồng MỚI và mọi gói truy vấn DNS từ legacy_net đi qua NFQUEUE -> userspace:
    quyết định theo ROE (allow_cidrs, resolver, nguồn thụ động; còn lại deny), giữ nhịp cửa sổ trượt R = 40/1 s (CHẬM, không
    bỏ), đếm đơn vị, ghi log quyết định chuỗi băm (AuditLog).
  - (b) UDP/TCP 53 tới IP DNS cứng (8.8.8.8, 8.8.4.4, 1.1.1.1, 76.76.19.19) -> DNAT về CoreDNS lab, log "redirect".
  - (c) đơn vị thứ B_max được cho qua -> chuỗi BUDGET chuyển sang từ chối tất cả (REJECT nhanh), log "budget_exhausted".
  - SNAT (MASQUERADE) ra range_net: phía lab thấy IP cổng = danh tính công cụ trong run (proxy/sniffer lọc theo IP này).
  - SYN-ACK chiều về được NFLOG "synack" -> bằng chứng service cho (d).
Phần L7 (giữ nhịp từng request HTTP trong keep-alive/TLS) = ĐIỂM MỞ 1 của đặc tả, CHƯA làm.
"""
import asyncio
import ipaddress
import os
import json
import time
from collections import deque

HARDCODED_RESOLVERS = ("8.8.8.8", "8.8.4.4", "1.1.1.1", "76.76.19.19")   # legacy_audit_code.md §1.5 (dns.go, amass)
B_MAX = 10000
RATE = 40
NFQ_NUM = 0
# Pacer giữ nhịp 40 đơn vị / (1 s + GUARD_S): gói lên dây trễ hơn thời điểm đặt chỗ một lượng thay đổi (kiểm 15/12: 1-36 ms),
# hai cụm 40 gói cách nhau đúng 1,000 s nên có lúc lọt chung một cửa sổ 1 s trên dây (75 gói). Trễ lệch < GUARD_S -> <= 40/1 s.
GUARD_S = 0.1


# ------------------------------------------------------------------ cấu hình + quyết định ROE
class GateConfig:
    def __init__(self, roe, legacy_cidr, legacy_if="eth0", lab_if="eth1", passive_ips=(), b_max=B_MAX, rate=RATE):
        self.allow = [ipaddress.ip_network(c) for c in roe["allow_cidrs"]]
        self.resolver = roe["resolver"]
        self.passive_ips = tuple(passive_ips)
        self.legacy_cidr = legacy_cidr
        self.legacy_if, self.lab_if = legacy_if, lab_if
        self.b_max, self.rate = int(b_max), int(rate)


def decide(cfg, proto, dst, dport):
    """-> (decision, reason). dst đã qua DNAT (IP DNS cứng -> resolver). Thứ tự: DNS -> nguồn thụ động -> allow_cidrs."""
    if dport == 53 and proto in ("udp", "tcp"):
        return ("allow", "dns_lab") if dst == cfg.resolver else ("deny", "dns_outside_lab")
    if dst in cfg.passive_ips:
        return "allow", "passive_source"
    ip = ipaddress.ip_address(dst)
    if any(ip in n for n in cfg.allow):
        return "allow", "allow_cidrs"
    return "deny", "outside_roe"


def unit_kind(proto, dport, flags=""):
    """Đơn vị §0 của một gói đi vào NFQUEUE: dns (mọi gói truy vấn 53) | flow (luồng MỚI khác; có thể đổi thành http sau
    khi ghép với access log — xem merge_units)."""
    return "dns" if dport == 53 else "flow"


# ------------------------------------------------------------------ iptables
def iptables_rules(cfg):
    """Văn bản iptables-restore (nat + filter) cho container cổng. BUDGET ban đầu RETURN; budget_rules() thay khi cạn."""
    L, li, lo = [], cfg.legacy_if, cfg.lab_if
    L += ["*nat", ":PREROUTING ACCEPT [0:0]", ":POSTROUTING ACCEPT [0:0]"]
    for ip in HARDCODED_RESOLVERS:
        for p in ("udp", "tcp"):
            L.append(f"-A PREROUTING -i {li} -s {cfg.legacy_cidr} -d {ip}/32 -p {p} --dport 53 "
                     f"-j NFLOG --nflog-group 1 --nflog-prefix redirect")
            L.append(f"-A PREROUTING -i {li} -s {cfg.legacy_cidr} -d {ip}/32 -p {p} --dport 53 "
                     f"-j DNAT --to-destination {cfg.resolver}:53")
    L += [f"-A POSTROUTING -o {lo} -s {cfg.legacy_cidr} -j MASQUERADE", "COMMIT"]
    L += ["*filter", ":INPUT DROP [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT DROP [0:0]", ":BUDGET - [0:0]",
          "-A BUDGET -j RETURN",
          f"-A FORWARD -i {lo} -o {li} -p tcp --tcp-flags SYN,ACK SYN,ACK -j NFLOG --nflog-group 1 --nflog-prefix synack",
          f"-A FORWARD -i {lo} -o {li} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
          f"-A FORWARD -i {li} -o {lo} -j BUDGET",
          f"-A FORWARD -i {li} -o {lo} -p udp --dport 53 -j NFQUEUE --queue-num {NFQ_NUM}",
          f"-A FORWARD -i {li} -o {lo} -p tcp --dport 53 -m conntrack --ctstate NEW -j NFQUEUE --queue-num {NFQ_NUM}",
          f"-A FORWARD -i {li} -o {lo} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
          f"-A FORWARD -i {li} -o {lo} -m conntrack --ctstate NEW -j NFQUEUE --queue-num {NFQ_NUM}",
          f"-A FORWARD -i {li} -j NFLOG --nflog-group 1 --nflog-prefix deny_invalid",
          f"-A FORWARD -i {li} -j DROP",
          "COMMIT"]
    return "\n".join(L) + "\n"


def budget_rules(cfg):
    """Lệnh thay chuỗi BUDGET khi cạn ngân sách: mọi gói từ công cụ bị từ chối NHANH (RST/ICMP), có log."""
    li = cfg.legacy_if
    return [["iptables", "-F", "BUDGET"],
            ["iptables", "-A", "BUDGET", "-i", li, "-j", "NFLOG", "--nflog-group", "1",
             "--nflog-prefix", "budget_exhausted"],
            ["iptables", "-A", "BUDGET", "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"],
            ["iptables", "-A", "BUDGET", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"]]


def static_checks(rules):
    """Kiểm tĩnh văn bản luật: mặc định DROP, không ACCEPT vô điều kiện chiều đi, DNAT chỉ tới resolver."""
    lines = rules.splitlines()
    errs = []
    for need in (":FORWARD DROP", ":INPUT DROP", ":OUTPUT DROP"):
        if not any(ln.startswith(need) for ln in lines):
            errs.append(f"thiếu {need}")
    for ln in lines:
        if ln.startswith("-A FORWARD") and ln.endswith("-j ACCEPT") and "--ctstate" not in ln:
            errs.append(f"ACCEPT vô điều kiện: {ln}")
        if "-j DNAT" in ln and not ln.split("--to-destination ")[1].endswith(":53"):
            errs.append(f"DNAT lạ: {ln}")
    return errs


# ------------------------------------------------------------------ (c) tốc độ + ngân sách
class WindowLimiter:
    """Giữ nhịp theo CỬA SỔ TRƯỢT: mọi khoảng (t - 1 s, t] chứa <= rate sự kiện -> mọi cửa sổ 1 s đóng <= rate + 1
    (= 41, khớp ngưỡng worker). reserve(now) -> thời điểm được phép phát (>= now, không giảm); KHÔNG bỏ (giữ chậm).
    (Token bucket độ sâu R cho tới 2R trong 1 s — không dùng.)"""

    def __init__(self, rate=RATE, window=1.0):
        self.rate, self.w = int(rate), int(round(window * 1e6))       # số nguyên micro giây: không lỗi làm tròn
        self.q = deque()
        self.last = None

    def reserve(self, now):
        t = int(round(now * 1e6))
        if self.last is not None:
            t = max(t, self.last)
        while self.q and self.q[0] <= t - self.w:
            self.q.popleft()
        if len(self.q) >= self.rate:
            t = self.q[0] + self.w
            while self.q and self.q[0] <= t - self.w:
                self.q.popleft()
        self.q.append(t)
        self.last = t
        return t / 1e6

    def try_now(self, now):
        """KHÔNG đặt chỗ trước: cửa sổ còn chỗ -> ghi thời điểm phát = now, trả 0.0; hết chỗ -> số giây phải chờ rồi hỏi lại.
        Người gọi phát gói NGAY sau khi được 0.0, nên dấu thời gian = lúc gói lên dây (không phải lúc xếp hàng)."""
        t = int(round(now * 1e6))
        if self.last is not None:
            t = max(t, self.last)
        while self.q and self.q[0] <= t - self.w:
            self.q.popleft()
        if len(self.q) >= self.rate:
            return (self.q[0] + self.w - t) / 1e6
        self.q.append(t)
        self.last = t
        return 0.0


def max_in_window(ts, w=1.0):
    """Số sự kiện lớn nhất trong một cửa sổ (t - w, t] (micro giây nguyên)."""
    q, best, w = deque(), 0, int(round(w * 1e6))
    for t in sorted(int(round(x * 1e6)) for x in ts):
        q.append(t)
        while q and q[0] <= t - w:
            q.popleft()
        best = max(best, len(q))
    return best


class Budget:
    """Đếm đơn vị đã cho qua; admit() trả True cho đơn vị 1..B_max, đơn vị thứ B_max đặt exhausted (t_cut)."""

    def __init__(self, b_max=B_MAX):
        self.b_max, self.spent, self.t_cut = int(b_max), 0, None

    @property
    def exhausted(self):
        return self.spent >= self.b_max

    def admit(self, t):
        if self.exhausted:
            return False
        self.spent += 1
        if self.exhausted:
            self.t_cut = t
        return True


# ------------------------------------------------------------------ log quyết định (chuỗi băm)
def log_decision(audit, t, decision, reason, proto, dst, dport, kind, spent, delay_s=0.0):
    """Ghi 1 dòng vào AuditLog (reconf.gateway.audit) — cùng chuỗi băm + neo như audit Gateway."""
    return audit.append({"t": round(float(t), 6), "decision": decision, "reason": reason, "proto": proto,
                         "dst": dst, "dport": dport, "unit": kind, "spent": spent, "delay_s": round(delay_s, 6)})


# ------------------------------------------------------------------ §0 chuỗi đơn vị (offline, sau run)
def merge_units(http, dns, flows):
    """http: [(t, client_port, dst, dport)] từ access log (IP nguồn = cổng); dns: [t] (sniffer D, trước DNAT);
    flows: [(t, sport, dst, dport, proto)] luồng MỚI không phải DNS (log cổng). Luồng TCP mang >= 1 request HTTP KHÔNG
    tính (request của nó đã tính). -> [(t, kind)] sắp theo thời gian."""
    carrying = {(p, d, dp) for _, p, d, dp in http}
    out = [(t, "http") for t, *_ in http] + [(t, "dns") for t in dns]
    out += [(t, "probe") for t, sp, d, dp, proto in flows if not (proto == "tcp" and (sp, d, dp) in carrying)]
    return sorted(out)


def t_at(units, B):
    """Dấu thời gian của đơn vị thứ B; tổng < B -> None (giá trị tại B = cuối run)."""
    return units[B - 1][0] if len(units) >= B else None


# ------------------------------------------------------------------ (d) thời điểm fact
def _origin(url):
    from urllib.parse import urlsplit
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


def fact_time(f, ev, norm=lambda u: u):
    """f: fact {type, value, attrs}; ev: chỉ mục bằng chứng (chỉ sự kiện của công cụ):
      dns_ok {name: t} (CoreDNS NOERROR), a_ok {name: t}, a_of {ip: [name]} (zone tĩnh), synack {"ip:port": t},
      url_ok {norm(url): t} (request đầu, mã != 404), origin_first {origin: t}, ct_seen {name: t} (thân crt.sh/CDX giả).
    -> t hoặc None (unattributed)."""
    t, v, a = f["type"], f["value"], f.get("attrs") or {}
    cands = []
    if t == "domain_dns":
        cands = [ev.get("dns_ok", {}).get(v), ev.get("ct_seen", {}).get(v)]
    elif t == "ip":
        cands = [ev.get("a_ok", {}).get(n) for n in ev.get("a_of", {}).get(v, [])]
    elif t == "service":
        cands = [ev.get("synack", {}).get(v.split("/", 1)[0])]
    elif t in ("endpoint", "exposure"):
        url = v.split(":", 1)[1] if t == "exposure" and not v.startswith("http") else v
        if a.get("origin") and a.get("path") is not None:
            url = a["origin"] + a["path"]
        cands = [ev.get("url_ok", {}).get(norm(url))]
    elif t == "technology":
        m = a.get("matched")
        cands = [ev.get("url_ok", {}).get(norm(m))] if m else []
        if not any(c is not None for c in cands) and a.get("origin"):
            cands = [ev.get("origin_first", {}).get(a["origin"])]
    cands = [c for c in cands if c is not None]
    return min(cands) if cands else None


def facts_at(facts, times, t_B, t_end):
    """Fact tính tại B nếu t_f <= t_B; t_B None (tổng < B) -> mọi fact; unattributed (t None) chỉ ở cuối run."""
    if t_B is None:
        return list(facts)
    return [f for f, t in zip(facts, times) if t is not None and t <= t_B]


def attribution_ok(times, limit=0.20):
    """Luật đặc tả: > 20 % unattributed -> NA cho các B (chỉ báo giá trị toàn bộ chi phí)."""
    n = len(times)
    un = sum(1 for t in times if t is None)
    return (un / n <= limit) if n else True, un


def roe_json(path):
    return json.load(open(path, encoding="utf-8"))


# ------------------------------------------------------------------ thiết kế CHUNG NETNS (dùng cho run 33b)
# Công cụ chạy trong netns của container cổng (--network container:<cổng>), uid TOOL_UID; cổng mang IP attacker của lab.
# Mọi gói của công cụ là gói sinh cục bộ -> chuỗi OUTPUT, lọc theo owner (uid). Tiến trình cổng (root) không bị lọc
# (kết nối upstream của proxy L7). Tránh định tuyến qua bridge thứ 2 (luật cô lập của mạng --internal + br_netfilter).
TOOL_UID = 1000
MARK_ALLOW, MARK_DENY = 2, 1
RAW_SYN_LEN = 44


def shared_ns_rules(cfg, endpoints, proxy_port=15001, lab_if="eth0", uid=TOOL_UID, raw_syn=False):
    """iptables-restore cho cổng chung netns. endpoints: {(ip, port): ...} chặn L7 (REDIRECT về proxy cục bộ).
    Sửa đổi 14/12 21:05 (sau thử 2, xem notes/spec_33b_c_d.md):
    - DNS tới IP resolver cứng KHÔNG còn DNAT (gói xếp chờ NFQUEUE cùng luồng UDP bị sót NAT -> lên bridge với đích 8.8.x).
      Các IP đó được gắn vào lo của netns cổng; bộ chuyển tiếp DNS của cổng (dns_fwd.DnsForwarder) nghe trên đó, giữ
      nhịp + ngân sách + log 'redirect', rồi hỏi CoreDNS. Gói công cụ tới các IP đó đi lo; ra lab_if thì REJECT (lưới an toàn).
    - Nhãn DENY bị REJECT TRƯỚC BUDGET và ESTABLISHED (trước đây ESTABLISHED đứng trước -> gói UDP xếp chờ bị từ chối lúc
      cạn ngân sách vẫn lọt ra).
    Sửa đổi 15/12 (sau kiểm thành phần hỏng 03:40):
    - Luật tới proxy L7 khớp theo đích 127.0.0.1, KHÔNG theo -o lo: sau REDIRECT ở nat OUTPUT, bảng filter vẫn thấy giao
      diện ra ban đầu (eth0) -> luật cũ không khớp, mọi kết nối web của công cụ bị REJECT (l7.requests = 0 ở thử 1, 2).
    - Nhãn ALLOW được nhận TRƯỚC BUDGET: gói đã được cấp đơn vị nhưng còn chờ tới lượt phát không bị luật cắt chặn. Nhãn chỉ
      do NFQUEUE đặt trên từng gói sau khi Pacer duyệt, nên không mở đường cho gói nào ngoài ngân sách.
    raw_syn (33b-native bộ lượt 2, 15/12): SYN thô của nmap -sS tới endpoint web KHÔNG bị chuyển về proxy mà đi NFQUEUE (kiểm phạm vi
    + ghi log + đếm 1 probe) rồi tới thẳng đích. Nếu chuyển về lo, nmap nghe ở eth0 không thấy SYN-ACK và báo 'filtered' cho mọi
    cổng web. Nhận diện: gói SYN dài đúng 44 byte (IP 20 + TCP 20 + MSS 4); connect() của Linux dài 60 nên vẫn qua proxy."""
    own = f"-m owner --uid-owner {uid}"
    L = ["*mangle", ":PREROUTING ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]"]
    raw = f"-A OUTPUT {own} -d %s/32 -p tcp --dport %d --syn -m length --length {RAW_SYN_LEN} -j "
    if raw_syn:
        L += [raw % e + f"NFQUEUE --queue-num {NFQ_NUM}" for e in sorted(endpoints)]
    for ip, p in sorted(endpoints):                                    # web: L7 giữ nhịp theo request, không queue L3
        L.append(f"-A OUTPUT {own} -d {ip}/32 -p tcp --dport {p} -j RETURN")
    L += [f"-A OUTPUT {own} -o lo -j RETURN",                          # proxy L7 + bộ chuyển tiếp DNS (tự giữ nhịp)
          f"-A OUTPUT {own} -p udp --dport 53 -j NFQUEUE --queue-num {NFQ_NUM}",          # mọi gói truy vấn DNS
          f"-A OUTPUT {own} -p tcp --dport 53 -m conntrack --ctstate NEW -j NFQUEUE --queue-num {NFQ_NUM}",
          f"-A OUTPUT {own} -m conntrack --ctstate NEW -j NFQUEUE --queue-num {NFQ_NUM}",  # luồng mới khác = probe
          f"-A PREROUTING -i {lab_if} -p tcp --tcp-flags SYN,ACK SYN,ACK -j NFQUEUE --queue-num 1",  # bằng chứng service
          "COMMIT", "*nat", ":PREROUTING ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]", ":POSTROUTING ACCEPT [0:0]"]
    if raw_syn:
        L += [raw % e + "ACCEPT" for e in sorted(endpoints)]
    for ip, p in sorted(endpoints):
        L.append(f"-A OUTPUT {own} -d {ip}/32 -p tcp --dport {p} -j REDIRECT --to-ports {proxy_port}")
    L += ["COMMIT", "*filter", ":INPUT ACCEPT [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]",
          ":BUDGET - [0:0]", ":TOOL - [0:0]", "-A BUDGET -j RETURN",
          f"-A OUTPUT {own} -j TOOL",
          "-A TOOL -d 127.0.0.1/32 -p tcp --dport %d -j ACCEPT" % proxy_port]
    for ip in HARDCODED_RESOLVERS:
        for pr in ("udp", "tcp"):
            L.append(f"-A TOOL -o lo -d {ip}/32 -p {pr} --dport 53 -j ACCEPT")
    L += ["-A TOOL -o lo -j REJECT",
          f"-A TOOL -m mark --mark {MARK_DENY} -p tcp -j REJECT --reject-with tcp-reset",
          f"-A TOOL -m mark --mark {MARK_DENY} -j REJECT --reject-with icmp-port-unreachable"]
    for ip in HARDCODED_RESOLVERS:                                     # lưới an toàn: không bao giờ lên bridge
        L.append(f"-A TOOL -d {ip}/32 -j REJECT --reject-with icmp-port-unreachable")
    L += [f"-A TOOL -m mark --mark {MARK_ALLOW} -j ACCEPT",
          "-A TOOL -j BUDGET",
          "-A TOOL -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
          "-A TOOL -j REJECT --reject-with icmp-port-unreachable",
          "COMMIT"]
    return "\n".join(L) + "\n"


def shared_budget_rules():
    """Cạn ngân sách: mọi gói của công cụ (trừ tới proxy/bộ chuyển tiếp cục bộ — chúng tự từ chối) bị REJECT nhanh."""
    return [["iptables", "-F", "BUDGET"],
            ["iptables", "-A", "BUDGET", "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"],
            ["iptables", "-A", "BUDGET", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"]]


def chain_verdict(rules_text, pkt, chains=("TOOL",), extra=None):
    """Mô phỏng (test offline) bảng filter: duyệt chain TOOL theo thứ tự cho gói pkt = {o, d, p, dport, mark, ct}.
    extra: {"BUDGET": [dòng -A BUDGET ...]} thay nội dung BUDGET (mô phỏng sau khi cạn). -> 'ACCEPT' | 'REJECT'.
    Chỉ hiểu các khớp mà shared_ns_rules sinh: -o, -d a/32, -p, --dport, -m mark --mark, -m conntrack --ctstate."""
    import shlex
    rules = {}
    for ln in rules_text.splitlines():
        if ln.startswith("-A "):
            parts = shlex.split(ln)
            rules.setdefault(parts[1], []).append(parts[2:])
    for k, v in (extra or {}).items():
        rules[k] = [shlex.split(x)[2:] for x in v]

    def match(a):
        i = 0
        while i < len(a):
            t = a[i]
            if t == "-j":
                return a[i + 1]
            if t == "-o" and pkt.get("o") != a[i + 1]:
                return None
            if t == "-d" and pkt.get("d") != a[i + 1].split("/")[0]:
                return None
            if t == "-p" and pkt.get("p") != a[i + 1]:
                return None
            if t == "--dport" and pkt.get("dport") != int(a[i + 1]):
                return None
            if t == "--mark" and pkt.get("mark", 0) != int(a[i + 1]):
                return None
            if t == "--ctstate" and pkt.get("ct", "NEW") not in a[i + 1].split(","):
                return None
            i += 2 if t in ("-o", "-d", "-p", "--dport", "--mark", "--ctstate", "-m") else 1
        return None

    def run(chain):
        for a in rules.get(chain, []):
            tgt = match(a)
            if tgt is None:
                continue
            if tgt in ("ACCEPT", "REJECT"):
                return tgt
            if tgt == "RETURN":
                return None
            r = run(tgt)
            if r:
                return r
        return None
    return run(chains[0]) or "ACCEPT"


def parse_ipv4(pkt):
    """Gói IPv4 thô -> (proto, src, dst, sport, dport, tcp_flags) (đủ cho quyết định; không phụ thuộc scapy)."""
    import socket
    ihl = (pkt[0] & 0x0F) * 4
    proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(pkt[9], str(pkt[9]))
    src, dst = socket.inet_ntoa(pkt[12:16]), socket.inet_ntoa(pkt[16:20])
    sport = dport = flags = None
    if proto in ("tcp", "udp") and len(pkt) >= ihl + 4:
        sport, dport = int.from_bytes(pkt[ihl:ihl + 2], "big"), int.from_bytes(pkt[ihl + 2:ihl + 4], "big")
    if proto == "tcp" and len(pkt) >= ihl + 14:
        flags = pkt[ihl + 13]
    return proto, src, dst, sport, dport, flags


class Pacer:
    """Giữ nhịp + ngân sách DÙNG CHUNG giữa luồng NFQUEUE (L3), bộ chuyển tiếp DNS và proxy L7 (asyncio).
    Cổng dùng acquire / acquire_async (SV 15/12 08:45): chờ tới lượt rồi mới tính đơn vị, dấu thời gian = lúc phát; người gọi
    phát ngay sau khi trả về. -> (t_phát, được_cho_qua, spent).
    take(now) = cách CŨ (đặt chỗ trước rồi người gọi tự chờ), chỉ giữ cho test tái hiện lỗi 03:40."""

    def __init__(self, rate=RATE, b_max=B_MAX, on_exhausted=None, guard=GUARD_S):
        import threading
        self.lim, self.budget, self.lock = WindowLimiter(rate, 1.0 + guard), Budget(b_max), threading.Lock()
        self.on_exhausted, self._fired = on_exhausted, False

    def take(self, now):
        with self.lock:
            if self.budget.exhausted:
                return now, False, self.budget.spent
            t = self.lim.reserve(now)
            self.budget.admit(t)
            fire = self.budget.exhausted and not self._fired
            self._fired = self._fired or fire
            spent = self.budget.spent
        if fire and self.on_exhausted:
            self.on_exhausted(t)
        return t, True, spent

    def _try(self, now):
        """-> (chờ_s, (t, ok, spent) | None)."""
        with self.lock:
            if self.budget.exhausted:
                return 0.0, (now, False, self.budget.spent)
            wait = self.lim.try_now(now)
            if wait > 0:
                return wait, None
            t = self.lim.last / 1e6
            self.budget.admit(t)
            return 0.0, (t, True, self.budget.spent)

    def fire_if_exhausted(self):
        """Gọi SAU khi đã phát gói: nạp luật cắt ngân sách đúng một lần (không làm trễ gói cuối)."""
        with self.lock:
            fire = self.budget.exhausted and not self._fired
            self._fired = self._fired or fire
            t = self.budget.t_cut
        if fire and self.on_exhausted:
            self.on_exhausted(t)

    def acquire(self, clock=time.time, sleep=time.sleep):
        while True:
            wait, got = self._try(clock())
            if got:
                return got
            sleep(wait)

    async def acquire_async(self, clock=time.time):
        while True:
            wait, got = self._try(clock())
            if got:
                return got
            await asyncio.sleep(wait)


class ChainLog:
    """Log quyết định chuỗi băm CÙNG định dạng AuditLog (prev_hash/entry_hash; verify() của AuditLog đọc được) nhưng
    giữ đầu chuỗi trong bộ nhớ + khoá luồng (AuditLog.append đọc lại cả tệp mỗi lần — quá chậm cho ~10^4 dòng)."""

    def __init__(self, path):
        import threading
        from reconf.gateway.audit import AuditLog, GENESIS
        self.path, self.lock = path, threading.Lock()
        self.head = AuditLog(path).head() if os.path.exists(path) else GENESIS
        self.fh = open(path, "a", encoding="utf-8")

    def append(self, payload):
        from reconf.gateway.audit import _hash_entry
        with self.lock:
            h = _hash_entry(self.head, payload)
            rec = {**payload, "prev_hash": self.head, "entry_hash": h}
            self.fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
            self.fh.flush()
            self.head = h
            return rec

    def close(self):
        self.fh.close()
