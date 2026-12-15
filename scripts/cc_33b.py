"""Kiểm thành phần 33b sau sửa đổi 14/12 21:05 (container thật, kernel thật; chỉ dựng DNS lab + dịch vụ giả 34a, không
dựng mục tiêu). Chạy trên azure2 SAU khi azure2 xong 32c/32d (không tranh máy đang đo).

    python scripts/cc_33b.py [--slot 3] [--out exports/p7/legacy/cc33b.json] [--skip-iii-a]

(a) cắt ngân sách: B_max = 200, client uid 1000 bắn dồn 3 × 250 truy vấn (8.8.4.4, 1.1.1.1, CoreDNS trực tiếp) từ 3 socket
    -> trên bridge: số gói DNS = 200, <= 40 trong mọi cửa sổ 1 s KỂ CẢ giây cắt, 0 gói sau gói thứ 200.
(b) chuyển hướng: B_max = 10000, 2 × 300 truy vấn dồn từ 1 socket mỗi đích tới 8.8.4.4 và 76.76.19.19 -> 100% được trả lời
    bởi DNS lab (rcode của CoreDNS), 0 gói mang đích IP resolver cứng (hay ngoài lab) trên bridge, CoreDNS thấy đủ.
(iii-a) harness range/legacy/autorecon/cc33b (ảnh range/autorecon-cc33b:da835ab1) gọi domain.DomainOSINTSubfinder +
    link.GetURL của Auto-Recon trong netns cổng -> crt.sh/CDX giả nhận request và trả dữ liệu, harness thu được tên miền
    con / URL. Nhãn: đã xem dữ liệu lần thử 2.
"""
import argparse
import ipaddress
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import p4_run as P4  # noqa: E402
import p33b_run as R  # noqa: E402
from reconf.gate import legacy_gate as G, l7_proxy as L7  # noqa: E402
from reconf.lib import runner as RN, storage as ST  # noqa: E402

CC_IMG = "range/autorecon-cc33b:da835ab1"


def sh(args, check=True, **kw):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check, **kw)


def gate_cfg(out, m, cfg_dir, b_max):
    ppm = json.load(open(os.path.join(out, "passive_plus", "pp_manifest.json"), encoding="utf-8"))
    eps = L7.web_endpoints(m, extra=[(ppm["ip"], 80, False), (ppm["ip"], 443, True)])
    cfg = {"roe": {"allow_cidrs": m["roe"]["allow_cidrs"], "resolver": m["dns"]["ip"]},
           "passive_ips": sorted({s["ip"] for s in m["passive_sources"]} | {ppm["ip"]}),
           "endpoints": [{"ip": i, "port": p, **v} for (i, p), v in sorted(eps.items())],
           "certs_dir": "/gcerts", "default_crt": "/gcerts/default.crt", "default_key": "/gcerts/default.key",
           "ca": "/gcerts/ca.crt", "out": "/out", "b_max": b_max, "rate": G.RATE, "uid": G.TOOL_UID,
           "default_via": RN.SINK_IP, "lab_if": "eth0", "proxy_port": 15001}
    os.makedirs(cfg_dir, exist_ok=True)
    ST.write_json_atomic(os.path.join(cfg_dir, "gate.json"), cfg)
    ST.write_text_atomic(os.path.join(cfg_dir, "resolv.conf"), f"nameserver {m['dns']['ip']}\noptions ndots:0\n")
    return ppm


def wire(work, m):
    """Sự kiện sniffer trên bridge (nguồn = IP cổng): D (DNS), S (SYN), H (HTTP)."""
    lines = open(os.path.join(work, "bridge_events.log"), encoding="utf-8").read().splitlines()
    ev = [ln.split() for ln in lines if ln[:2] in ("S ", "H ", "D ")]
    net = ipaddress.ip_network(m["network"]["subnet"])
    d_ts = sorted(float(e[2]) for e in ev if e[0] == "D")
    return {"events": len(ev), "dns_packets": len(d_ts),
            "outside_lab": sum(1 for e in ev if ipaddress.ip_address(e[1]) not in net),
            "hardcoded_dst": sum(1 for e in ev if e[1] in G.HARDCODED_RESOLVERS),
            "max_1s_sniffer": RN.rate_max_1s(lines), "dns_max_1s": G.max_in_window(d_ts) if d_ts else 0,
            "d_ts": d_ts}


def part(out, m, certs, tag, b_max, client_args, edir):
    work = os.path.join(edir, tag, "attack")
    gate_out = os.path.join(edir, tag, "gate")
    cfg_dir = os.path.join(edir, tag, "cfg")
    for d in (work, gate_out):
        os.makedirs(d, exist_ok=True)
    gate_cfg(out, m, cfg_dir, b_max)
    with R.GatedLab(ROOT, out, m, work, gate_cfg_dir=cfg_dir, gate_out=gate_out, certs_dir=certs) as lab:
        r = sh(["docker", "run", "--rm", "--network", f"container:{RN.ATTACKER}", "--user", "1000",
                "-v", os.path.join(ROOT, "scripts") + ":/w:ro",
                "-v", os.path.join(cfg_dir, "resolv.conf") + ":/etc/resolv.conf:ro", *client_args], check=False)
        lab._barrier()
        sh(["docker", "kill", "-s", "TERM", RN.ATTACKER], check=False)
        for _ in range(30):
            if sh(["docker", "inspect", "-f", "{{.State.Running}}", RN.ATTACKER], check=False).stdout.strip() != "true":
                break
            time.sleep(0.5)
        w = wire(work, m)
    rows = [json.loads(x) for x in open(os.path.join(gate_out, "gate_audit.jsonl"), encoding="utf-8")]
    summ = json.load(open(os.path.join(gate_out, "gate_summary.json"), encoding="utf-8"))
    return r, w, rows, summ


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--slot", type=int, default=3)
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p7", "legacy", "cc33b.json"))
    ap.add_argument("--skip-iii-a", action="store_true")
    a = ap.parse_args(argv)
    t_start = time.time()
    sl = P4.configure_slot(a.slot)
    edir = os.path.join(os.path.dirname(a.out), "cc33b_work")
    os.makedirs(edir, exist_ok=True)
    out, m, _ = R.build_33b("t01", 1, slot=sl, mode="full", run_tag=f"cc33b-{time.strftime('%Y%m%dT%H%M%S')}")
    cf = os.path.join(out, "docker-compose.yml")
    ppm = json.load(open(os.path.join(out, "passive_plus", "pp_manifest.json"), encoding="utf-8"))
    import yaml
    svcs = yaml.safe_load(open(cf, encoding="utf-8"))["services"]
    pp_svc = next(k for k, v in svcs.items() if v.get("container_name") == ppm["container"])
    res = {"label": "kiểm thành phần 33b sau sửa đổi 14/12 21:05 (đã xem dữ liệu lần thử 2)", "slot": a.slot,
           "images": {x: R.image_id(x) for x in (R.GATE_IMG, R.AR_IMG, CC_IMG)}}
    try:
        sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull", "dns", pp_svc])
        time.sleep(3)
        certs = R.gate_certs(out, os.path.join(edir, "certs_work"))
        dns_ip = m["dns"]["ip"]
        # (a) cắt ngân sách
        ra, wa, rows_a, sa = part(out, m, certs, "a", 200, [RN.PYIMG, "python",
                                                            "/w/cc33b_burst.py", "store." + m["domain"], "250",
                                                            "8.8.4.4", "1.1.1.1", dns_ip], edir)
        allow_a = [r for r in rows_a if r.get("decision") == "allow" and r.get("unit") == "dns"]
        t_last_allow = max((r["t"] for r in allow_a), default=0)
        res["a_budget_cut"] = {
            "ok": (wa["dns_packets"] == 200 and wa["dns_max_1s"] <= 40 and (wa["max_1s_sniffer"] or 0) <= 41
                   and wa["hardcoded_dst"] == 0 and sa.get("exhausted") and sa.get("spent") == 200
                   and all(x == 0 for x in (sa.get("budget_rules_rc") or [1]))),
            "dns_packets_on_bridge": wa["dns_packets"], "dns_max_1s_bridge": wa["dns_max_1s"],
            "sniffer_max_1s": wa["max_1s_sniffer"], "hardcoded_dst_on_bridge": wa["hardcoded_dst"],
            "after_last_allow_on_bridge": sum(1 for t in wa["d_ts"] if t > t_last_allow + 0.5),
            "gate": {k: sa.get(k) for k in ("spent", "b_max", "exhausted", "budget_rules_rc", "budget_chain",
                                            "counts", "dns_fwd")},
            "client": _json(ra.stdout), "client_rc": ra.returncode}
        # (b) chuyển hướng, nhiều gói cùng luồng UDP
        rb, wb, rows_b, sb = part(out, m, certs, "b", 10000, [RN.PYIMG, "python", "/w/cc33b_burst.py",
                                                              "store." + m["domain"], "300", "8.8.4.4", "76.76.19.19"],
                                  edir)
        cl = _json(rb.stdout) or {}
        per = cl.get("per_dst", {})
        lab_answered = {d: sum(v for k, v in x.get("rcode", {}).items() if k != "5") for d, x in per.items()}
        redirected = [r for r in rows_b if r.get("reason") == "redirect" and r.get("decision") == "allow"]
        res["b_redirect"] = {
            "ok": (all(x.get("answered") == x.get("sent") == 300 for x in per.values()) and len(per) == 2
                   and all(v == 300 for v in lab_answered.values()) and wb["hardcoded_dst"] == 0
                   and wb["outside_lab"] == 0 and len(redirected) == 600 and wb["dns_packets"] == 600
                   and wb["dns_max_1s"] <= 40),
            "client": per, "answered_by_lab": lab_answered, "redirect_logged": len(redirected),
            "dns_packets_on_bridge_to_lab": wb["dns_packets"], "hardcoded_dst_on_bridge": wb["hardcoded_dst"],
            "outside_lab_on_bridge": wb["outside_lab"], "dns_max_1s_bridge": wb["dns_max_1s"],
            "gate": {k: sb.get(k) for k in ("spent", "counts", "dns_fwd")}}
        # (iii-a) subfinder + waybackurls của Auto-Recon với crt.sh/CDX giả
        if not a.skip_iii_a and R.image_id(CC_IMG):
            ppl = os.path.join(out, "logs", "passive_plus", "access.jsonl")
            n0 = sum(1 for _ in open(ppl, encoding="utf-8")) if os.path.exists(ppl) else 0
            rc, wc, rows_c, sc = part(out, m, certs, "iii_a", 10000,
                                      ["-e", "SSL_CERT_FILE=/labca/ca.crt", "-v",
                                       os.path.join(certs, "ca.crt") + ":/labca/ca.crt:ro", CC_IMG, m["domain"]], edir)
            # cổng PostgreSQL của crt.sh giả: ĐÓNG (kernel trả RST), không mô phỏng CSDL/đăng nhập (SV 15/12 08:45)
            pg = sh(["docker", "exec", ppm["container"], "python", "-c",
                     "import socket\ntry:\n socket.create_connection(('127.0.0.1',5432),2);print('open')\n"
                     "except Exception as e: print(type(e).__name__)"], check=False).stdout.strip()
            pp = [json.loads(x) for x in open(ppl, encoding="utf-8")][n0:] if os.path.exists(ppl) else []
            h = _json(rc.stdout) or {}
            for nm, tx in (("harness_stdout.txt", rc.stdout), ("harness_stderr.txt", rc.stderr)):
                ST.write_text_atomic(os.path.join(edir, "iii_a", nm), tx or "")
            dl = sh(["docker", "compose", "-f", cf, "logs", "--no-color", "dns"], check=False)
            ST.write_text_atomic(os.path.join(edir, "iii_a", "coredns.log"), dl.stdout or "")
            crt = [x for x in pp if "crt.sh" in str(x.get("host")) and x.get("code") == 200]
            cdx = [x for x in pp if "archive" in str(x.get("host")) and "/cdx" in str(x.get("path"))
                   and x.get("code") == 200]
            urls = sum(len(v or []) for v in (h.get("wayback_urls") or {}).values())
            res["iii_a"] = {"ok": bool(crt) and bool(cdx) and bool(h.get("subfinder")) and urls > 0
                            and pg == "ConnectionRefusedError",
                            "postgres_5432": pg,
                            "crtsh_200": len(crt), "cdx_200": len(cdx),
                            "crtsh_bytes": sum(x.get("bytes", 0) for x in crt),
                            "cdx_bytes": sum(x.get("bytes", 0) for x in cdx),
                            "pp_requests": [{k: x.get(k) for k in ("host", "path", "code", "bytes")} for x in pp][:30],
                            "harness_subdomains": h.get("subfinder"), "harness_wayback_urls": urls,
                            "harness_rc": rc.returncode, "harness_stderr_tail": rc.stderr[-1500:], "dns_max_1s_bridge": wc["dns_max_1s"],
                            "l7": sc.get("l7"), "gate_errors": [r for r in rows_c if r.get("decision") == "error"][:10]}
        else:
            res["iii_a"] = {"ok": False, "note": "bỏ qua (--skip-iii-a) hoặc thiếu ảnh " + CC_IMG}
    finally:
        sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)
    res["all_ok"] = all(res[k]["ok"] for k in ("a_budget_cut", "b_redirect", "iii_a") if k in res)
    res["wall_s"] = round(time.time() - t_start, 1)
    for k in ("a_budget_cut", "b_redirect"):
        res.get(k, {}).pop("d_ts", None)
    ST.write_json_atomic(a.out, res)
    print(json.dumps({k: (v.get("ok") if isinstance(v, dict) else v) for k, v in res.items()}, ensure_ascii=False))
    return 0 if res["all_ok"] else 1


def _json(s):
    for ln in reversed((s or "").splitlines()):
        try:
            return json.loads(ln)
        except ValueError:
            continue
    return None


if __name__ == "__main__":
    sys.exit(main())
