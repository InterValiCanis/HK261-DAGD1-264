"""Kiem nhanh (<= 5 phut): Suricata KHONG co SYS_NICE (cap_add = NET_ADMIN, NET_RAW nhu compose moi).

Mang internal rieng p9_suri 10.253.0.0/24 (ngoai moi khe lab, khong ra Internet); 1 server + 1 client python;
Suricata network_mode host, --pcap=any, BPF 'net 10.253.0.0/24', luat local cua bien the t01-s1 (khong sua).
Dat khi: (1) suricata.log khong co dong <Error>/E: ; (2) phat lai 400 request HTTP; (3) bo dem capture.kernel_drops = 0
(su kien stats cuoi cua eve.json - stats.log bo qua bo dem = 0) va capture.kernel_packets > 0.
--control: them SYS_NICE (doi chung A/B, khong phai dieu kien dat).
Ghi: exports/p4/diag/suricata_nice_check.json (khoa "nice_dropped" / "control_sys_nice")
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "src")]
import compose as v1  # noqa: E402
from reconf.lib.runner import PYIMG  # noqa: E402
from reconf.lib import hostenv as HE  # noqa: E402

NET, SUBNET, SRV_IP = "p9_suri", "10.253.0.0/24", "10.253.0.10"
SRV, CLI, IDS = "p9_suri_srv", "p9_suri_cli", "p9_suri_ids"
N_REQ = 400
SERVER = ("import http.server\n"
          "class H(http.server.BaseHTTPRequestHandler):\n"
          "    protocol_version='HTTP/1.0'\n"
          "    def do_GET(s):\n"
          "        s.send_response(200); s.send_header('Content-Length','2'); s.end_headers(); s.wfile.write(b'ok')\n"
          "    def log_message(s,*a): pass\n"
          "http.server.ThreadingHTTPServer(('0.0.0.0',80),H).serve_forever()\n")
CLIENT = ("import http.client,sys\n"
          "ok=0\n"
          "for i in range(%d):\n"
          "    c=http.client.HTTPConnection('%s',80,timeout=5); c.request('GET','/r/%%d'%%i)\n"
          "    ok+=c.getresponse().status==200; c.close()\n"
          "print(ok)\n") % (N_REQ, SRV_IP)


def sh(a, check=True, timeout=120):
    r = subprocess.run(a, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(a[:5])} rc={r.returncode}: {r.stderr[-300:]}")
    return r


def last_stat(stats_text, key):
    vals = re.findall(r"^%s\s*\|\s*\S+\s*\|\s*(\d+)" % re.escape(key), stats_text, re.M)
    return int(vals[-1]) if vals else None


def eve_last_stats(path):
    last = None
    for ln in open(path, encoding="utf-8", errors="replace"):
        if '"event_type":"stats"' in ln:
            last = ln
    return json.loads(last)["stats"] if last else {}


def eve_count(path, et):
    return sum(1 for ln in open(path, encoding="utf-8", errors="replace") if f'"event_type":"{et}"' in ln)


def cleanup():
    for c in (CLI, SRV, IDS):
        sh(["docker", "rm", "-f", c], check=False)
    sh(["docker", "network", "rm", NET], check=False)


def main(control=False):
    if HE.free_guard_gb() < 6:
        raise SystemExit("DUNG: o C: < 6 GB")
    svc = v1.sensor_services(SUBNET)["ids"]
    caps = svc["cap_add"] + (["SYS_NICE"] if control else [])
    work = tempfile.mkdtemp(prefix="p9suri_", dir=os.path.join(ROOT, "build"))
    logs = os.path.join(work, "logs")
    os.makedirs(logs)
    rules = os.path.join(ROOT, "build", "t01-s1", "suricata", "rules")
    res = {"cap_add": caps, "requests": N_REQ, "started": time.strftime("%Y-%m-%dT%H:%M:%S")}
    t0 = time.monotonic()
    cleanup()
    try:
        sh(["docker", "network", "create", "--internal", "--subnet", SUBNET, NET])
        sh(["docker", "run", "-d", "--name", SRV, "--network", NET, "--ip", SRV_IP, "--cap-drop", "NET_RAW",
            PYIMG, "python", "-c", SERVER])
        cmd = svc["command"][:-1] + [f"net {SUBNET}"]
        sh(["docker", "run", "-d", "--name", IDS, "--network", "host"] + sum((["--cap-add", c] for c in caps), [])
           + ["-v", rules + ":/rules:ro", "-v", logs + ":/var/log/suricata", svc["image"]] + cmd)
        for _ in range(90):                                     # cho Suricata vao trang thai bat goi
            lg = open(os.path.join(logs, "suricata.log"), encoding="utf-8", errors="replace").read() \
                if os.path.exists(os.path.join(logs, "suricata.log")) else ""
            if "Engine started" in lg or "all " in lg and "packet processing threads" in lg:
                break
            time.sleep(1)
        out = sh(["docker", "run", "--rm", "--name", CLI, "--network", NET, "--cap-drop", "NET_RAW", PYIMG,
                  "python", "-c", CLIENT], timeout=120).stdout.strip()
        res["client_ok"] = int(out.splitlines()[-1])
        time.sleep(18)                                          # >= 2 chu ky stats (8 s mac dinh)
        sh(["docker", "stop", "-t", "15", IDS], check=False)
        res["ids_state"] = sh(["docker", "inspect", "-f", "{{.State.ExitCode}} {{.State.OOMKilled}}", IDS],
                              check=False).stdout.strip()
        res["ids_caps"] = json.loads(sh(["docker", "inspect", "-f", "{{json .HostConfig.CapAdd}}", IDS]).stdout)
        lg = open(os.path.join(logs, "suricata.log"), encoding="utf-8", errors="replace").read()
        st = open(os.path.join(logs, "stats.log"), encoding="utf-8", errors="replace").read() \
            if os.path.exists(os.path.join(logs, "stats.log")) else ""
        errs = [ln for ln in lg.splitlines() if re.search(r"<Error>|\bE: |\[ERRCODE", ln)]
        warns = [ln for ln in lg.splitlines() if re.search(r"<Warning>|\bW: ", ln)]
        res.update({"errors": errs, "warnings": warns[:20],
                    "nice_mentions": [ln for ln in lg.splitlines() if re.search(r"nice|priority|setpriority", ln, re.I)],
                    "stats_log_decoder_pkts": last_stat(st, "decoder.pkts")})
        ev = eve_last_stats(os.path.join(logs, "eve.json"))
        cap = ev.get("capture") or {}
        res.update({"kernel_packets": cap.get("kernel_packets"), "kernel_drops": cap.get("kernel_drops"),
                    "kernel_ifdrops": cap.get("kernel_ifdrops"), "decoder_pkts": (ev.get("decoder") or {}).get("pkts"),
                    "eve_http_events": eve_count(os.path.join(logs, "eve.json"), "http"),
                    "pcap_summary": [ln for ln in lg.splitlines() if "drop" in ln.lower()]})
        res["pass"] = (not errs and res["client_ok"] == N_REQ and res["kernel_drops"] == 0
                       and (res["kernel_packets"] or 0) > 0)
    finally:
        cleanup()
        res["wall_s"] = round(time.monotonic() - t0, 1)
    p = os.path.join(ROOT, "exports", "p4", "diag", "suricata_nice_check.json")
    doc = json.load(open(p, encoding="utf-8")) if os.path.exists(p) else {}
    doc["control_sys_nice" if control else "nice_dropped"] = res
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in res.items() if k != "warnings"}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main(control="--control" in sys.argv)
