"""Kiểm luật tường lửa trên máy chủ chặn công cụ 33b (10.10.250.5) tới IP gateway của mạng lab = chính máy host (10.10.0.1).
SV duyệt 15/12 ~15:00; KHÔNG sửa cổng hay Auto-Recon. Dựng lab t01-s1, một container mang ĐÚNG IP công cụ (không qua cổng, nên đo riêng
tường lửa). Luật phải được nạp SẴN; script KHÔNG BAO GIỜ gỡ luật (SV 15/12 ~17:00: gỡ kiểm soát an toàn phải hỏi trước). Bằng chứng luật
hoạt động: bộ đếm gói của chính luật tăng đúng lúc dò, và Zeek thấy gói dò trên mạng lab.

    python scripts/cc_33n_firewall.py [--out exports/p7/legacy/cc33n_firewall.json]
Đạt khi: 0/65535 cổng của 10.10.0.1 nối được; bộ đếm của luật tăng ít nhất 65535 gói; mục tiêu lab vẫn nối được; DNS lab phân giải đúng."""
import argparse
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import p4_run as P4  # noqa: E402
import p33b_run as R  # noqa: E402
from reconf.lib import library as L, runner as RN, storage as ST  # noqa: E402

PROBE = r'''
import asyncio, json, socket, sys
host, ports, targets, dns, name = json.loads(sys.argv[1])
def a_records(d):
    # chi phan ANSWER, bo authority/additional
    def skip(i):
        while d[i]:
            if d[i] >= 192: return i + 2
            i += d[i] + 1
        return i + 1
    i, out = skip(12) + 4, []
    for _ in range(int.from_bytes(d[6:8], "big")):
        i = skip(i); t, n = int.from_bytes(d[i:i + 2], "big"), int.from_bytes(d[i + 8:i + 10], "big")
        if t == 1: out.append(socket.inet_ntoa(d[i + 10:i + 14]))
        i += 10 + n
    return out
async def one(ip, p, sem, t):
    async with sem:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, p), t); w.close(); return p
        except (OSError, asyncio.TimeoutError): return None
async def main():
    sem = asyncio.Semaphore(900)
    lo, hi = ports
    op = [p for p in await asyncio.gather(*[one(host, p, sem, 1.0) for p in range(lo, hi + 1)]) if p]
    tg = {f"{i}:{p}": bool(await one(i, p, sem, 3.0)) for i, p in targets}
    return op, tg
op, tg = asyncio.run(main())
q = b"\x12\x34\x01\x00\x00\x01" + bytes(6) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); ans = None
try:
    s.sendto(q, (dns, 53)); ans = a_records(s.recv(4096))
except OSError as e: ans = type(e).__name__
print(json.dumps({"open_on_host": op, "targets": tg, "dns": ans}))
'''


def rule_there(tool, gw):
    return subprocess.run(["sudo", "-n", "iptables", "-w", "-C", "INPUT", "-s", tool + "/32", "-d", gw + "/32", "-j", "DROP"],
                          capture_output=True, text=True).returncode == 0


def dropped(tool, gw):
    """Số gói luật đã bỏ (cột pkts của iptables -nvxL)."""
    t = subprocess.run(["sudo", "-n", "iptables", "-w", "-nvxL", "INPUT"], capture_output=True, text=True).stdout
    return sum(int(x[0]) for x in map(str.split, t.splitlines()) if len(x) > 8 and x[2] == "DROP" and x[7] == tool and x[8] == gw)


def zeek_to(out, tool, gw):
    """Số luồng công cụ -> máy host trong conn.log (cổng 22, tổng): chứng minh "0 kết nối" ở các lượt thật là đo được, không phải Zeek mù."""
    hdr, n = [], {"22": 0, "all": 0}
    for ln in open(os.path.join(out, "zeek", "logs", "conn.log"), encoding="utf-8"):
        if ln.startswith("#fields"):
            hdr = ln.rstrip("\n").split("\t")[1:]
        elif not ln.startswith("#"):
            d = dict(zip(hdr, ln.rstrip("\n").split("\t")))
            if d.get("id.orig_h") == tool and d.get("id.resp_h") == gw:
                n["all"] += 1
                n["22"] += d["id.resp_p"] == "22"
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p7", "legacy", "cc33n_firewall.json"))
    a = ap.parse_args()
    sl = P4.configure_slot(0)
    out, m, _ = R.build_33b("t01", 1, slot=sl, mode="full", run_tag=f"ccfw-{time.strftime('%Y%m%dT%H%M%S')}")
    cf, tool, gw = os.path.join(out, "docker-compose.yml"), RN.ATTACKER_IP, L.deny_ips_of(m)[0]
    if not rule_there(tool, gw):
        print("chưa nạp luật", tool, "->", gw)
        return 1
    direct = [(h["ip"], p) for h in m["hosts"] if h["expose"] == "direct" for p in h["ports"].values()]
    targets = [(m["proxy"]["ip"], p) for p in m["proxy"]["listen"]] + direct
    name, want = "store." + m["domain"], m["proxy"]["ip"]
    res = {"tool_ip": tool, "host_ip": gw, "dns_ip": m["dns"]["ip"], "rule": f"iptables -w -I INPUT 1 -s {tool}/32 -d {gw}/32 -j DROP"}

    def probe(ports):
        r = R.sh(["docker", "run", "--rm", "--network", RN.NETWORK, "--ip", tool, "--ulimit", "nofile=4096:4096", RN.PYIMG, "python", "-c", PROBE,
                  json.dumps([gw, ports, targets, m["dns"]["ip"], name])], check=False)
        return json.loads(r.stdout) if r.returncode == 0 else {"error": r.stderr[-500:]}
    try:
        R.sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"])
        time.sleep(40)
        res["docker_gateway"] = R.sh(["docker", "network", "inspect", "-f", "{{range .IPAM.Config}}{{.Gateway}}{{end}}", RN.NETWORK], check=False).stdout.strip()
        n0 = dropped(tool, gw)
        res["with_rule"] = probe([1, 65535])
        res["packets_dropped_by_rule"] = dropped(tool, gw) - n0
    finally:
        R.sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "15"], check=False)
    res["zeek_flows_to_host"] = zeek_to(out, tool, gw)
    w = res["with_rule"]
    res["checks"] = {"rule_counter_moved": res["packets_dropped_by_rule"] >= 65535, "host_all_ports_blocked": w.get("open_on_host") == [],
                     "lab_targets_reachable": bool(w.get("targets")) and all(w["targets"].values()), "lab_dns_ok": w.get("dns") == [want] and m["dns"]["ip"] != gw,
                     "zeek_sees_traffic_to_host": res["zeek_flows_to_host"]["22"] > 0,
                     "rule_present_at_end": rule_there(tool, gw)}
    res["ok"] = all(res["checks"].values())
    ST.write_json_atomic(a.out, res)
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
