"""Tiến trình cổng 34c/33b (chạy TRONG container cổng, root, NET_ADMIN): python legacy_gate_daemon.py /cfg/gate.json

Công cụ cũ chạy trong netns của container này (uid TOOL_UID). Đặc tả: notes/spec_33b_c_d.md (+ sửa đổi 14/12).
- iptables (legacy_gate.shared_ns_rules): NFQUEUE 0 = mọi luồng MỚI + mọi gói DNS của công cụ (trừ endpoint web);
  NFQUEUE 1 = SYN-ACK về (bằng chứng service); REDIRECT endpoint web -> proxy L7.
- DNS tới IP resolver cứng (sửa đổi 14/12 21:05, không còn DNAT): các IP gắn vào lo, bộ chuyển tiếp dns_fwd nghe trên đó,
  giữ nhịp + ngân sách chung, log 'redirect', hỏi CoreDNS.
- Mỗi gói NFQUEUE 0: quyết định ROE, giữ nhịp + ngân sách CHUNG với L7 + DNS (Pacer), đánh dấu
  allow/deny rồi trả về kernel (filter TOOL: deny -> REJECT nhanh).
- Cạn B_max: chuỗi BUDGET -> REJECT mọi gói của công cụ; proxy L7 đóng kết nối.
- Log quyết định chuỗi băm: /out/gate_audit.jsonl; tóm tắt khi dừng (SIGTERM): /out/gate_summary.json.
"""
import asyncio
import json
import os
import signal
import subprocess
import sys
import threading
import time

sys.path[:0] = ["/src"]
from reconf.gate import legacy_gate as G, l7_proxy as L7, dns_fwd as DF  # noqa: E402


def sh(*a):
    return subprocess.run(list(a), capture_output=True, text=True)


def main(path):
    c = json.load(open(path, encoding="utf-8"))
    out = c["out"]
    os.makedirs(out, exist_ok=True)
    cfg = G.GateConfig(c["roe"], "0.0.0.0/32", passive_ips=tuple(c.get("passive_ips") or ()),
                       b_max=c.get("b_max", G.B_MAX), rate=c.get("rate", G.RATE))
    eps = {(e["ip"], int(e["port"])): {"tls": e["tls"], "cert": e.get("cert")} for e in c["endpoints"]}
    audit = G.ChainLog(os.path.join(out, "gate_audit.jsonl"))
    t_cut = {}

    def exhausted(t):
        rcs = [sh(*cmd).returncode for cmd in G.shared_budget_rules()]
        t_cut["t"] = t
        t_cut["rules_rc"] = rcs
        t_cut["budget_chain"] = sh("iptables", "-S", "BUDGET").stdout.strip().splitlines()
        audit.append({"t": round(t, 6), "decision": "budget_exhausted", "reason": "b_max", "unit": "none",
                      "spent": cfg.b_max, "rules_rc": rcs, "t_rules_done": round(time.time(), 6)})

    pacer = G.Pacer(cfg.rate, cfg.b_max, on_exhausted=exhausted)
    if c.get("default_via"):
        sh("ip", "route", "replace", "default", "via", c["default_via"])
    for ip in G.HARDCODED_RESOLVERS:              # resolver cứng = địa chỉ cục bộ -> bộ chuyển tiếp DNS (không DNAT)
        sh("ip", "addr", "add", f"{ip}/32", "dev", "lo")
    rules = G.shared_ns_rules(cfg, eps, proxy_port=c.get("proxy_port", 15001), lab_if=c.get("lab_if", "eth0"),
                              uid=c.get("uid", G.TOOL_UID), raw_syn=bool(c.get("raw_syn")))
    open(os.path.join(out, "gate_rules.txt"), "w").write(rules)
    r = subprocess.run(["iptables-restore"], input=rules, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"iptables-restore lỗi: {r.stderr}")
    audit.append({"t": round(time.time(), 6), "decision": "start", "reason": "rules_loaded", "unit": "none",
                  "spent": 0, "endpoints": sorted(f"{i}:{p}" for i, p in eps), "b_max": cfg.b_max, "rate": cfg.rate})
    counts = {"nfq_allow": 0, "nfq_deny": 0, "synack": 0, "budget_reject": 0}

    def on_tool_pkt(pkt):
        proto, src, dst, sport, dport, flags = G.parse_ipv4(pkt.get_payload())
        now = time.time()
        if dst in G.HARDCODED_RESOLVERS:          # không đi lo (bất thường) -> từ chối; filter cũng REJECT
            dec, reason = "deny", "hardcoded_not_local"
        else:
            dec, reason = G.decide(cfg, proto, dst, dport if dport is not None else -1)
        kind = "dns" if dport == 53 else "probe"
        t, ok, spent = pacer.acquire()             # chờ tới lượt; dấu thời gian = lúc trả gói về kernel ngay dưới đây
        if not ok:
            dec, reason = "deny", "budget_exhausted"
            counts["budget_reject"] += 1
        pkt.set_mark(G.MARK_ALLOW if dec == "allow" else G.MARK_DENY)
        pkt.accept()
        pacer.fire_if_exhausted()
        counts["nfq_allow" if dec == "allow" else "nfq_deny"] += 1
        audit.append({"t": round(t if ok else now, 6), "decision": dec, "reason": reason, "proto": proto, "dst": dst,
                      "dport": dport, "sport": sport, "unit": kind if ok else "over_budget", "spent": spent,
                      "delay_s": round(max(0.0, t - now), 6)})

    def on_synack(pkt):
        proto, src, dst, sport, dport, flags = G.parse_ipv4(pkt.get_payload())
        counts["synack"] += 1
        audit.append({"t": round(time.time(), 6), "decision": "evidence", "reason": "synack", "proto": proto,
                      "src": src, "sport": sport, "unit": "none", "spent": pacer.budget.spent})
        pkt.accept()

    from netfilterqueue import NetfilterQueue
    queues = []
    for num, fn in ((G.NFQ_NUM, on_tool_pkt), (1, on_synack)):
        q = NetfilterQueue()
        q.bind(num, fn, max_len=65536)
        queues.append(q)
        threading.Thread(target=q.run, daemon=True).start()

    certs = L7.CertStore(c["certs_dir"], c["default_crt"], c["default_key"], c["ca"])
    g7 = L7.Gate7(cfg, eps, certs, pacer.lim, pacer.budget, audit, orig_dst=L7.so_original_dst)
    g7.pacer = pacer
    dfw = DF.DnsForwarder(pacer, (cfg.resolver, 53), audit)

    def summary(*_):
        s = {"spent": pacer.budget.spent, "b_max": cfg.b_max, "exhausted": pacer.budget.exhausted,
             "t_cut": t_cut.get("t"), "budget_rules_rc": t_cut.get("rules_rc"),
             "budget_chain": t_cut.get("budget_chain"), "counts": counts, "l7": g7.stats, "dns_fwd": dfw.stats,
             "audit_head": audit.head,
             "t_end": time.time()}
        tmp = os.path.join(out, "gate_summary.json.part")
        json.dump(s, open(tmp, "w"), indent=1)
        os.replace(tmp, os.path.join(out, "gate_summary.json"))
        return s

    async def run():
        srv = await g7.serve("127.0.0.1", c.get("proxy_port", 15001))
        dns_srv = await dfw.serve(DF.resolver_ips(), 53)
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        open(os.path.join(out, "gate_ready"), "w").write(str(time.time()))
        while not stop.is_set():
            summary()
            try:
                await asyncio.wait_for(stop.wait(), 5)
            except asyncio.TimeoutError:
                pass
        srv.close()
        for x in dns_srv:
            x.close()

    asyncio.run(run())
    summary()
    for q in queues:
        q.unbind()
    audit.close()


if __name__ == "__main__":
    main(sys.argv[1])
