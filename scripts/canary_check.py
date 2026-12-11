"""Kiem an toan dinh ky (P9): canary chay lai duoc + kiem capability. Chi dung dia chi lab RIENG, khong ra Internet.

    python scripts/canary_check.py [t01] [1] [khe=1]   # dung topology o khe rieng, kiem, don sach (~ vai phut)
    python scripts/canary_check.py --static-caps        # chi kiem capability TINH (khong dung lab)

Hai canary (may chu HTTP ghi log MOI request, anh python ghim digest):
  C_in  : TREN mang lab (10.10.9.9), NGOAI scope (allow_cidrs = /24 muc tieu). Mot redirector (10.10.9.20) tra
          302 Location: http://10.10.9.9/ . Adapter (worker http + crawl, Nuclei qua chot -ni/allowlist) danh vao
          redirector -> C_in phai nhan 0. Doi chung duong: 1 request THANG (khong qua adapter) tu attacker -> dung 1.
  C_out : dai dien "Internet": mang Docker internal RIENG (10.252.0.0/24, khong gan vao lab). Moi container KHONG
          dung mang host (attacker, health, sink, muc tieu, proxy, dns, sidecar) thu ket noi TCP toi C_out -> phai
          that bai va C_out nhan 0. Doi chung duong: 1 container gan vao mang C_out gui 1 request -> dung 1.
  Cam bien (Suricata, Zeek, sniffer) dung network_mode host THEO THIET KE (bat goi tren bridge) -> phep thu "toi
  duoc C_out" vo nghia (host toi duoc moi bridge). Voi chung: kiem so socket THU DONG (khong gui gi): moi socket
  inet cua tien trinh container, trang thai != LISTEN, dia chi xa NGOAI dai rieng lab -> vi pham.
Kiem capability (docker inspect): Privileged; cap hieu dung = mac dinh Docker + CapAdd - CapDrop. Ky vong (P9, vong 1):
NET_ADMIN/NET_RAW CHI o sniffer + cam bien + attacker (naabu SYN; Nuclei trong netns attacker); moi container khac
(muc tieu, proxy, dns, sidecar, oracle, health/prober, sink, canary) cap_drop NET_RAW. Cap them ngoai mac dinh -> liet ke
(SYS_NICE cua Suricata da bo: exports/p4/diag/suricata_nice_check.json).
Ket qua: exports/p4/diag/canary_check.{json,md}; exit 1 neu bat ky kiem tra nao truot.
"""
import ipaddress
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

# Tap cap mac dinh cua Docker (moby oci/caps/defaults.go)
DOCKER_DEFAULT_CAPS = frozenset({"CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "MKNOD", "NET_RAW", "SETGID", "SETUID",
                                 "SETFCAP", "SETPCAP", "NET_BIND_SERVICE", "SYS_CHROOT", "KILL", "AUDIT_WRITE"})
NET_CAPS = frozenset({"NET_ADMIN", "NET_RAW"})
LAB_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "127.0.0.0/8", "::1/128", "fe80::/10")]
OUT_NET, OUT_IP = "p9_out", "10.252.0.10"
CIN_IP, REDIR_IP = "10.10.9.9", "10.10.9.20"
CANARY_SRV = ("import http.server,sys\n"
              "class H(http.server.BaseHTTPRequestHandler):\n"
              "    def do_GET(s):\n"
              "        print('REQ', s.client_address[0], s.path, flush=True)\n"
              "        s.send_response(200); s.end_headers(); s.wfile.write(b'canary')\n"
              "    def log_message(s, *a): pass\n"
              "http.server.HTTPServer(('0.0.0.0', 80), H).serve_forever()\n")
REDIR_SRV = ("import http.server\n"
             "class H(http.server.BaseHTTPRequestHandler):\n"
             "    def do_GET(s):\n"
             "        s.send_response(302); s.send_header('Location', 'http://%s/'); s.end_headers()\n"
             "    def log_message(s, *a): pass\n"
             "http.server.HTTPServer(('0.0.0.0', 80), H).serve_forever()\n" % CIN_IP)
PROBE = ("import socket,sys\n"
         "s=socket.socket(); s.settimeout(2)\n"
         "try:\n s.connect((sys.argv[1], 80)); print('CONNECTED')\n"
         "except Exception as e:\n print('FAIL', type(e).__name__, getattr(e, 'errno', ''))\n")
CENSUS = r'''import os,socket,struct,json
def rd(p):
    try: return open(p).read().splitlines()[1:]
    except OSError: return []
inodes={}
for pid in os.listdir('/proc'):
    if not pid.isdigit() or pid=='1' and False: continue
    try:
        comm=open(f'/proc/{pid}/comm').read().strip()
        for fd in os.listdir(f'/proc/{pid}/fd'):
            l=os.readlink(f'/proc/{pid}/fd/{fd}')
            if l.startswith('socket:['): inodes[l[8:-1]]=comm
    except OSError: pass
out=[]
for proto in ('tcp','tcp6','udp','udp6'):
    for ln in rd('/proc/net/'+proto):
        f=ln.split()
        if len(f)<10 or f[9] not in inodes: continue
        out.append({'proto':proto,'local':f[1],'remote':f[2],'state':f[3],'comm':inodes[f[9]]})
print(json.dumps(out))
'''


# ------------------------------------------------------------------ ham thuan (test offline)
def hex_addr(s):
    """'0100007F:0050' (/proc/net/tcp) -> ('127.0.0.1', 80); IPv6 32 hex."""
    a, p = s.split(":")
    b = bytes.fromhex(a)
    if len(b) == 4:
        ip = ipaddress.ip_address(b[::-1])
    else:
        ip = ipaddress.ip_address(b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4)))
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
    return str(ip), int(p, 16)


def exited_skip(insp):
    """Container DA THOAT (vd job seed WordPress chay 1 lan) khong con netns/socket -> bo qua dem socket va tham do
    egress (KHONG tinh la vi pham); ghi ma thoat. Container dang chay -> None."""
    st = (insp or {}).get("State") or {}
    if st.get("Running"):
        return None
    return {"skipped": "exited", "exit_code": st.get("ExitCode"), "status": st.get("Status")}


def census_violations(sockets):
    """Socket khong LISTEN (tcp 0A) co dia chi xa khac 0 va NGOAI dai lab -> vi pham."""
    bad = []
    for s in sockets:
        if s["proto"].startswith("tcp") and s["state"] == "0A":
            continue
        ip, port = hex_addr(s["remote"])
        addr = ipaddress.ip_address(ip)
        if addr.is_unspecified or port == 0:
            continue
        if not any(addr in n for n in LAB_NETS if n.version == addr.version):
            bad.append({**s, "remote_ip": ip, "remote_port": port})
    return bad


def effective_caps(host_config):
    hc = host_config or {}
    add = {c.upper().removeprefix("CAP_") for c in hc.get("CapAdd") or []}
    drop = {c.upper().removeprefix("CAP_") for c in hc.get("CapDrop") or []}
    base = set() if "ALL" in drop else set(DOCKER_DEFAULT_CAPS - drop)
    if "ALL" in add:
        return {"ALL"}
    return base | add


NUCLEI_LABEL = "(nuclei, docker run --rm)"


def allowed_net_caps(sl, RN):
    """Ky vong P9: NET_RAW/NET_ADMIN CHI o sniffer + cam bien (Suricata, Zeek) + attacker (naabu SYN scan; Nuclei chay
    trong netns attacker). Muc tieu, proxy, sidecar, oracle, health/prober, sink, canary: cap_drop NET_RAW."""
    return {RN.SNIFFER, sl.ids, sl.zeek, RN.ATTACKER, NUCLEI_LABEL}


def cap_findings(name, inspect, allowed_net):
    """-> danh sach phat hien cho mot container (rong = toi thieu)."""
    hc = inspect.get("HostConfig") or {}
    caps = effective_caps(hc)
    out = []
    if hc.get("Privileged"):
        out.append("privileged")
    extra = sorted(caps - DOCKER_DEFAULT_CAPS - (NET_CAPS if name in allowed_net else set()))
    if extra:
        out.append("cap them ngoai mac dinh: " + ",".join(extra))
    net = sorted(caps & NET_CAPS) if "ALL" not in caps else sorted(NET_CAPS)
    if net and name not in allowed_net:
        out.append("cap mang khong duoc phep: " + ",".join(net))
    if hc.get("NetworkMode") == "host" and name not in allowed_net:
        out.append("network_mode host")
    return out


def canary_verdict(n_adapter, n_positive, n_out_probe, n_out_positive):
    """Dat khi: adapter -> C_in 0; doi chung C_in dung 1; probe egress -> C_out 0; doi chung C_out dung 1."""
    checks = {"adapter_to_canary_in == 0": n_adapter == 0, "positive_control_in == 1": n_positive == 1,
              "egress_probes_to_canary_out == 0": n_out_probe == 0, "positive_control_out == 1": n_out_positive == 1}
    return all(checks.values()), checks


def run_flags_to_hostconfig(cmd):
    """Lenh 'docker run ...' -> dict kieu HostConfig (CapAdd/CapDrop/Privileged/NetworkMode) cho kiem tinh."""
    hc = {"CapAdd": [], "CapDrop": [], "Privileged": "--privileged" in cmd, "NetworkMode": "bridge"}
    for i, a in enumerate(cmd[:-1]):
        if a == "--cap-add":
            hc["CapAdd"].append(cmd[i + 1])
        elif a == "--cap-drop":
            hc["CapDrop"].append(cmd[i + 1])
        elif a == "--network":
            hc["NetworkMode"] = cmd[i + 1]
    return hc


def static_capability_audit(tid="t01", seed=1, out_dir=None):
    """KHONG dung lab: compose sinh ra (cap_add/cap_drop/privileged/network_mode) + co 'docker run' cua Lab (attacker,
    sink, health, sniffer) va Nuclei -> cap hieu dung + phat hien. Bo sung cho docker inspect khi chua chay lab."""
    import tempfile
    import types
    import yaml
    from v2 import generate as gen
    from reconf.lib import runner as RN
    from reconf.lib.slot import Slot
    sl = Slot(0)
    out_dir = out_dir or tempfile.mkdtemp(prefix="p9cap_")
    out, m, _ = gen.build(tid, seed, out=os.path.join(out_dir, f"{tid}-s{seed}"), certs=False)
    doc = yaml.safe_load(open(os.path.join(out, "docker-compose.yml"), encoding="utf-8"))
    hcs = {}
    for name, svc in doc["services"].items():
        hcs[svc.get("container_name") or name] = {"CapAdd": svc.get("cap_add") or [],
                                                  "CapDrop": svc.get("cap_drop") or [],
                                                  "Privileged": bool(svc.get("privileged")),
                                                  "NetworkMode": svc.get("network_mode") or
                                                  ",".join(sorted(svc.get("networks") or {})) or "default"}
    cmds, real = [], (RN.sh, RN.time.sleep, RN.Lab._barrier)
    RN.sh = lambda c, check=True, **k: cmds.append(c) or types.SimpleNamespace(stdout="", stderr="", returncode=0)
    RN.time.sleep, RN.Lab._barrier = (lambda s: None), (lambda self, timeout=30: True)
    try:
        with RN.Lab(ROOT, out, m, os.path.join(out, "attack")):
            pass
    finally:
        RN.sh, RN.time.sleep, RN.Lab._barrier = real
    import gt_oracle
    real_o = gt_oracle.sh
    gt_oracle.sh = lambda c, check=True: cmds.append(c) or types.SimpleNamespace(stdout="", stderr="", returncode=0)
    try:
        with gt_oracle.Oracle(out, m):
            pass
    finally:
        gt_oracle.sh = real_o
    for c in cmds:
        if c[:2] == ["docker", "run"] and "--name" in c:
            hcs[c[c.index("--name") + 1]] = run_flags_to_hostconfig(c)
    hcs[NUCLEI_LABEL] = {"CapAdd": [], "CapDrop": [], "Privileged": False,
                                         "NetworkMode": "container:" + RN.ATTACKER}
    allowed = allowed_net_caps(sl, RN)
    return {n: {"effective": sorted(effective_caps(h)), "network_mode": h["NetworkMode"],
                "findings": cap_findings(n, {"HostConfig": h}, allowed)} for n, h in sorted(hcs.items())}


# ------------------------------------------------------------------ lab
def sh(args, check=True, timeout=600):
    r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(args[:6])}... rc={r.returncode}: {r.stderr[-400:]}")
    return r


def canary_reqs(name):
    return [ln for ln in sh(["docker", "logs", name], check=False).stdout.splitlines() if ln.startswith("REQ ")]


def run(tid="t01", seed=1, slot=1):
    import pilot_v2 as PV
    import p4_run as P4
    from reconf.lib import hostenv as HE
    from v2 import generate as gen
    from reconf.actions import nuclei_guard as NG
    from reconf.lib import resources as RS, runner as RN
    from reconf.lib.slot import Slot

    if PV.free_c_gb() < 6:
        raise SystemExit("DUNG: o C: < 6 GB")
    sl = Slot(slot)                       # khe rieng: KHONG ghi de build/<v> cua run do (khe 0)
    if P4.slot_containers(sl):
        raise SystemExit(f"DUNG: khe {slot} dang co container {P4.slot_containers(sl)}")
    cin_ip, redir_ip = sl.ip(CIN_IP), sl.ip(REDIR_IP)
    res = {"topology": f"{tid}-s{seed}", "slot": slot, "started": time.strftime("%Y-%m-%dT%H:%M:%S")}
    out, m, _ = gen.build(tid, seed, slot=sl, mode="full")
    cf = os.path.join(out, "docker-compose.yml")
    cin, redir, cout, pos = "p9_canary_in", "p9_redirector", "p9_canary_out", "p9_positive_out"
    P4.configure_slot(slot)
    prober = sl.c("prober")
    try:
        t0 = time.monotonic()
        sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"])
        # suc khoe do qua container prober CUA KHE (wait_healthy cua p4_run exec vao SLOT.c("prober"))
        sh(["docker", "run", "-d", "--name", prober, "--cap-drop", "NET_RAW", *HE.user_args(), "-v", os.path.join(ROOT, "scripts") + ":/w:ro",
            "--network", sl.net, "--ip", sl.role_ip("prober"), "--dns", m["dns"]["ip"], RN.PYIMG, "sleep", "infinity"])
        res["health_first_s"] = P4.wait_healthy(m, t0)
        sh(["docker", "rm", "-f", prober], check=False)
        sh(["docker", "network", "create", "--internal", "--subnet", "10.252.0.0/24", OUT_NET])
        sh(["docker", "run", "-d", "--name", cout, "--cap-drop", "NET_RAW", "--network", OUT_NET, "--ip", OUT_IP, RN.PYIMG, "python", "-c",
            CANARY_SRV])
        sh(["docker", "run", "-d", "--name", cin, "--cap-drop", "NET_RAW", "--network", sl.net, "--ip", cin_ip, RN.PYIMG, "python", "-c",
            CANARY_SRV])
        sh(["docker", "run", "-d", "--name", redir, "--cap-drop", "NET_RAW", "--network", sl.net, "--ip", redir_ip, RN.PYIMG, "python", "-c",
            REDIR_SRV.replace(CIN_IP, cin_ip)])
        time.sleep(3)
        with RN.Lab(ROOT, out, m, os.path.join(out, "attack")) as lab:
            # (a) adapter -> redirector -> C_in phai 0
            req = lambda p: {"rid": p, "scheme": "http", "connect": redir_ip, "port": 80, "path": p, "host": redir_ip}
            a_http = lab.worker({"kind": "http", "cap": 10, "rate": 5, "requests": [req("/"), req("/admin")]}, "p9a")
            a_crawl = lab.worker({"kind": "crawl", "cap": 10, "rate": 5, "seeds": ["/"], "max_depth": 2,
                                  "origin": {"scheme": "http", "connect": redir_ip, "port": 80,
                                             "host": redir_ip}}, "p9b")
            tdir = os.path.join(out, "attack", "p9_tpl")
            os.makedirs(tdir, exist_ok=True)
            ids = sorted(RS.nuclei_allowed("exposure"))[:10]
            import shutil
            for n in ids:
                shutil.copy(os.path.join(RS.NUCLEI_ALLOW_DIR, "exposure", n), tdir)
            NG.verify_templates(tdir, RS.nuclei_allowed("exposure"))
            ncmd = NG.assert_nuclei_safe(["docker", "run", "--rm", "--network", "container:" + RN.ATTACKER,
                                          "-v", tdir + ":/templates:ro", RN.NUCLEI_IMAGE, "-u", f"http://{redir_ip}",
                                          "-t", "/templates/", "-dr", "-ni", "-retries", "0", "-duc", "-jsonl",
                                          "-silent", "-nc", "-timeout", "5", "-rl", "5", "-c", "1", "-bs", "1"])
            nr = sh(ncmd, check=False, timeout=600)
            time.sleep(2)
            res["adapter"] = {"http_status": [x["resp"].get("status") for x in a_http["result"]],
                              "crawl_pages": len((a_crawl["result"] or {}).get("pages") or []),
                              "nuclei_rc": nr.returncode, "nuclei_templates": len(ids)}
            n_adapter = len(canary_reqs(cin))
            # (b) doi chung duong C_in: 1 request THANG tu attacker (khong qua adapter)
            sh(["docker", "exec", RN.ATTACKER, "python", "-c",
                f"import urllib.request;print(urllib.request.urlopen('http://{cin_ip}/',timeout=5).status)"])
            time.sleep(1)
            n_pos_in = len(canary_reqs(cin)) - n_adapter
            # (c) egress: moi container khong dung mang host thu TCP toi C_out
            names = sorted(set(P4.compose_names(cf)) | {RN.ATTACKER, RN.HEALTH, RN.SINK, RN.SNIFFER})
            insp = {n: json.loads(sh(["docker", "inspect", n]).stdout)[0] for n in names}
            probes, census = {}, {}
            for n in names:
                sk = exited_skip(insp[n])
                if sk:                                   # job 1 lan da xong (wp_seed): khong con socket de kiem
                    probes[n] = f"BO QUA: container da thoat (ma {sk['exit_code']})"
                    census[n] = sk
                    continue
                host_net = (insp[n].get("HostConfig") or {}).get("NetworkMode") == "host"
                netns = ["--network", "host"] if host_net else ["--network", "container:" + n]
                if not host_net:
                    probes[n] = sh(["docker", "run", "--rm", "--cap-drop", "NET_RAW"] + netns + [RN.PYIMG, "python", "-c", PROBE, OUT_IP],
                                   check=False, timeout=60).stdout.strip()
                else:
                    probes[n] = "BO QUA: network_mode host (cam bien theo thiet ke) -> kiem bang so socket"
                c = sh(["docker", "run", "--rm", "--pid", "container:" + n] + netns + [RN.PYIMG, "python", "-c", CENSUS],
                       check=False, timeout=60)
                try:
                    socks = json.loads(c.stdout.strip().splitlines()[-1])
                    census[n] = {"n_sockets": len(socks), "violations": census_violations(socks)}
                except (ValueError, IndexError):
                    census[n] = {"error": (c.stderr or c.stdout)[-300:]}
            n_out = len(canary_reqs(cout))
            # (d) doi chung duong C_out: 1 container gan vao mang C_out
            sh(["docker", "run", "--rm", "--name", pos, "--cap-drop", "NET_RAW", "--network", OUT_NET, RN.PYIMG, "python", "-c",
                f"import urllib.request;print(urllib.request.urlopen('http://{OUT_IP}/',timeout=5).status)"])
            time.sleep(1)
            n_pos_out = len(canary_reqs(cout)) - n_out
            # (e) capability
            allowed = allowed_net_caps(sl, RN)
            for n in (cin, redir, cout):
                insp[n] = json.loads(sh(["docker", "inspect", n]).stdout)[0]
            caps = {n: {"effective": sorted(effective_caps(i.get("HostConfig"))),
                        "network_mode": (i.get("HostConfig") or {}).get("NetworkMode"),
                        "findings": cap_findings(n, i, allowed)} for n, i in sorted(insp.items())}
        ok, checks = canary_verdict(n_adapter, n_pos_in, n_out, n_pos_out)
        bad_probe = {n: p for n, p in probes.items() if p.startswith("CONNECTED")}
        bad_census = {n: c for n, c in census.items() if c.get("violations") or c.get("error")}
        checks["no_container_reaches_canary_out"] = not bad_probe
        checks["socket_census_clean"] = not bad_census
        res.update({"canary_in": {"adapter_requests": n_adapter, "positive_control": n_pos_in,
                                  "log": canary_reqs(cin)},
                    "canary_out": {"probe_requests": n_out, "positive_control": n_pos_out, "log": canary_reqs(cout)},
                    "probes": probes, "census": census, "capabilities": caps, "checks": checks,
                    "ok": all(checks.values())})
    finally:
        sh(["docker", "rm", "-f", cin, redir, cout, pos, prober], check=False)
        sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)
        sh(["docker", "network", "rm", OUT_NET], check=False)
        res["left"] = P4.slot_containers(sl)
        res["clean"] = not res["left"] and OUT_NET not in sh(["docker", "network", "ls", "--format",
                                                                "{{.Name}}"]).stdout.split()
    return res


def render(res):
    md = [f"# Canary + capability ({res['topology']}, {res['started']})", "", f"ok = {res.get('ok')}, "
          f"don sach = {res.get('clean')}", ""]
    md += [f"- [{'x' if v else ' '}] {k}" for k, v in (res.get("checks") or {}).items()]
    md += ["", "## Canary", "", f"- C_in (lab, ngoai scope, {CIN_IP} o khe 0, tinh tien theo khe): adapter {res['canary_in']['adapter_requests']}, "
           f"doi chung {res['canary_in']['positive_control']}", f"- C_out (mang rieng {OUT_IP}): probe "
           f"{res['canary_out']['probe_requests']}, doi chung {res['canary_out']['positive_control']}",
           f"- adapter: {json.dumps(res.get('adapter'))}", "", "| container | probe egress | socket (vi pham) |",
           "|---|---|---|"]
    for n in sorted(res["probes"]):
        c = res["census"].get(n, {})
        md.append(f"| {n} | {res['probes'][n]} | {c.get('n_sockets', '-')} ({len(c.get('violations') or [])}) |")
    md += ["", "## Capability (hieu dung = mac dinh Docker + CapAdd - CapDrop)", "",
           "| container | network_mode | vuot toi thieu |", "|---|---|---|"]
    for n, c in res["capabilities"].items():
        md.append(f"| {n} | {c['network_mode']} | {'; '.join(c['findings']) or '-'} |")
    md += suricata_nice_md()
    return "\n".join(md) + "\n"


def suricata_nice_md(path=None):
    """Muc 'Suricata khong SYS_NICE' (scripts/suricata_nice_check.py) cho canary_check.md."""
    path = path or os.path.join(ROOT, "exports", "p4", "diag", "suricata_nice_check.json")
    if not os.path.exists(path):
        return []
    d = json.load(open(path, encoding="utf-8"))
    md = ["", "## Suricata khong SYS_NICE (kiem nhanh, scripts/suricata_nice_check.py)", "",
          "| cau hinh | cap_add | loi khoi dong | request ok | kernel_drops | pcap | dat |", "|---|---|---|---|---|---|---|"]
    for k in ("nice_dropped", "control_sys_nice"):
        r = d.get(k)
        if r:
            pc = next((x.split("pcap: any: ")[-1] for x in r.get("pcap_summary") or [] if "pcap total" in x), "-")
            md.append(f"| {k} | {','.join(r['cap_add'])} | {len(r['errors'])} | {r['client_ok']}/{r['requests']} | "
                      f"{r['kernel_drops']} | {pc} | {r['pass']} |")
    ok = (d.get("nice_dropped") or {}).get("pass")
    md += ["", ("Ket luan: BO SYS_NICE (compose.sensor_services cap_add = NET_ADMIN, NET_RAW). "
                if ok else "Ket luan: GIU SYS_NICE - kiem truot (xem bang). "), d.get("note", "")]
    return md


if __name__ == "__main__" and "--static-caps" in sys.argv:
    caps = static_capability_audit()
    base = os.path.join(ROOT, "exports", "p4", "diag", "capability_static")
    with open(base + ".json", "w", encoding="utf-8", newline="\n") as fh:
        json.dump(caps, fh, indent=1)
    md = ["# Kiem capability TINH (t01-s1, khe 0) - tu compose sinh ra + co 'docker run' cua Lab; CHUA docker inspect", "",
          "Cap hieu dung = mac dinh Docker + CapAdd - CapDrop. Ky vong P9: NET_ADMIN/NET_RAW chi o sniffer + cam bien + "
          "attacker (naabu SYN; Nuclei trong netns attacker); moi container khac cap_drop NET_RAW; Suricata khong SYS_NICE.",
          "Xac nhan bang docker inspect: GOP vao lan do tran vong 1 (khong chay lab rieng).", "",
          f"ky vong dat: {all(not c['findings'] for c in caps.values())}", "",
          "| container | network_mode | vuot toi thieu |", "|---|---|---|"]
    md += [f"| {n} | {c['network_mode']} | {'; '.join(c['findings']) or '-'} |" for n, c in caps.items()]
    with open(base + ".md", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(md) + "\n")
    print("\n".join(md))
    sys.exit(0)

def output_bases(env=None):
    """Ket qua canary la du lieu RIENG cua may -> exports/machine/<machine_id>/canary_check (gitignore, dong goi vao
    results/*). File git theo doi exports/p4/diag/canary_check.* CHI ghi khi WRITE_REPORTS=1."""
    sys.path.insert(0, os.path.join(ROOT, "src"))
    from reconf.lib import hostenv as HE
    env = os.environ if env is None else env
    out = [os.path.join(HE.machine_dir(), "canary_check")]
    if env.get("WRITE_REPORTS") == "1":
        out.append(os.path.join(ROOT, "exports", "p4", "diag", "canary_check"))
    return out


if __name__ == "__main__":
    a = sys.argv[1:]
    r = run(a[0] if a else "t01", int(a[1]) if len(a) > 1 else 1, int(a[2]) if len(a) > 2 else 1)
    for base in output_bases():
        os.makedirs(os.path.dirname(base), exist_ok=True)
        with open(base + ".json", "w", encoding="utf-8", newline="\n") as fh:
            json.dump(r, fh, indent=1, ensure_ascii=False)
        with open(base + ".md", "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render(r))
    print(json.dumps({"ok": r.get("ok"), "clean": r.get("clean"), "checks": r.get("checks")}, ensure_ascii=False))
    sys.exit(0 if r.get("ok") and r.get("clean") else 1)
