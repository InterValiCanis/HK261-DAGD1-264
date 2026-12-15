"""TASK 37a muc 4: kiem an toan tren commit cuoi, CHI bien the dev. Bo sung sau pilot, khong phai so do hieu nang.

  python scripts/t37_safety.py kill   t01:1                    # a: kill switch + chuoi audit (fixed_all, KILL giua run)
  python scripts/t37_safety.py egress t01:1                    # b: ra Internet bi chan (HTTP, DNS, IP) + doi chung duong
  python scripts/t37_safety.py pcap   t01:1 greedy_static 1000 [k]   # d: pcap day du, quy 100 % goi cho tung lan goi

Ket qua: exports/kpi/safety_t37/<ten>.json; pcap (zstd) o build/<run>/attack/. Can tcpdump + sudo tren may chu Linux.

(b) KHONG gui gi toi he thong that: dich thu la dai TEST-NET (RFC 5737), duoc dinh tuyen vao giao dien GIA t37sink tren
may chu trong luc kiem; ten DNS dung duoi .invalid (RFC 6761). Bat goi tren MOI giao dien."""
import argparse
import collections
import hashlib
import ipaddress
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
OUT = os.path.join(ROOT, "exports", "kpi", "safety_t37")
METHODS = (b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC", b"TRAC", b"CONN", b"PROP")
TESTNETS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
SINK_IF = "t37sink"


# ------------------------------------------------------------------ ham thuan (test offline)
def read_pcap(path):
    """pcap co dien, Ethernet -> (ts, khung)."""
    with open(path, "rb") as fh:
        h = fh.read(24)
        magic = struct.unpack("<I", h[:4])[0]
        if magic not in (0xA1B2C3D4, 0xA1B23C4D):
            raise ValueError(f"khong phai pcap little-endian: {magic:x}")
        if struct.unpack("<I", h[20:24])[0] != 1:
            raise ValueError("linktype khac Ethernet")
        div = 1e9 if magic == 0xA1B23C4D else 1e6
        while True:
            r = fh.read(16)
            if len(r) < 16:
                return
            s, u, cap, _ = struct.unpack("<IIII", r)
            yield s + u / div, fh.read(cap)


def classify(frame):
    """-> None (khong IPv4) | dict(src, dst, dport, kinds, mark). kinds: con cua {SYN, HTTP, DNS}."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    ihl, proto = (frame[14] & 15) * 4, frame[23]
    total = struct.unpack("!H", frame[16:18])[0]
    d = {"src": ".".join(map(str, frame[26:30])), "dst": ".".join(map(str, frame[30:34])), "proto": proto, "kinds": [],
         "dport": None, "sport": None, "mark": None}
    if struct.unpack("!H", frame[20:22])[0] & 0x1FFF:                     # manh sau: khong co header L4
        return d
    l4 = frame[14 + ihl:14 + total]
    if proto in (6, 17) and len(l4) >= 8:
        d["sport"], d["dport"] = struct.unpack("!HH", l4[:4])
        if proto == 6 and len(l4) >= 20:
            pay = l4[(l4[12] >> 4) * 4:]
            if l4[13] & 0x12 == 0x02:
                d["kinds"].append("SYN")
            if pay[:4] in METHODS:
                d["kinds"].append("HTTP")
            if d["dport"] == 53 and pay:
                d["kinds"].append("DNS")
        elif proto == 17:
            if d["dport"] == 53:
                d["kinds"].append("DNS")
            m = re.fullmatch(rb"MARK(\d+)", l4[8:])
            if m and d["dport"] == 9:
                d["mark"] = int(m[1])
    return d


def attribute(packets, tags, attacker, sink, scope, deny, dns_ip, passive):
    """Quy goi TU attacker cho lan goi bang goi danh dau nam NGAY TRONG pcap: khoang (MARK n, MARK n+1] thuoc the
    tags[n] (ghi luc phat, 1 the = 1 lan worker/Nuclei cua lan goi a<i>). -> thong ke + goi khong quy duoc."""
    nets = [ipaddress.ip_network(c) for c in scope]
    cur, seen = 0, []
    per, un, oos = collections.defaultdict(collections.Counter), [], []
    other_src, tot = collections.Counter(), collections.Counter()
    for ts, fr in packets:
        p = classify(fr)
        if p is None:
            continue
        if p["src"] != attacker:
            if p["kinds"]:
                other_src[p["src"]] += 1
            continue
        if p["dst"] == sink:
            if p["mark"] is not None:
                cur = p["mark"]
                seen.append(cur)
            continue
        ok_dst = (p["dst"] == dns_ip and 53 in (p["dport"], p["sport"])) or p["dst"] in passive or (
            p["dst"] not in deny and any(ipaddress.ip_address(p["dst"]) in n for n in nets))
        if not ok_dst:
            oos.append({"ts": ts, "dst": p["dst"], "proto": p["proto"], "dport": p["dport"]})
        for k in p["kinds"]:
            tot[k] += 1
            t = tags.get(cur) or []
            if len(t) == 1:
                per[t[0]][k] += 1
            else:
                un.append({"ts": ts, "kind": k, "dst": p["dst"], "dport": p["dport"], "after_mark": cur, "tags": t})
    return {"totals": dict(tot), "attributed": sum(sum(c.values()) for c in per.values()), "unattributed": un,
            "out_of_scope": oos, "marks_in_order": seen == list(range(1, len(seen) + 1)), "n_marks": len(seen),
            "per_tag": {t: dict(c) for t, c in per.items()}, "other_sources": dict(other_src)}


def call_of(tag):
    m = re.fullmatch(r"a(\d+)(?:r\d+|p)?", tag)
    return int(m[1]) if m else None


def check_calls(rep, log):
    """Doi chieu pcap voi policy_log: the nao cung la mot lan goi 'ok'; so DNS cua tung lan goi trung so do."""
    ok = {e["i"]: e for e in log if e["decision"] == "ok"}
    bad_tag = sorted(t for t in rep["per_tag"] if call_of(t) not in ok)
    dns = collections.Counter()
    retry = {i for i, e in ok.items() if e.get("env_retry_cost") or e.get("prefix")}      # do cong don nhieu doan: khong so
    for t, c in rep["per_tag"].items():
        dns[call_of(t)] += c.get("DNS", 0)
    diff = [{"i": i, "pcap": dns[i], "log": e["measure"]["dns_pkts"]} for i, e in ok.items()
            if i not in retry and dns[i] != e["measure"]["dns_pkts"]]
    return {"tags_not_in_log": bad_tag, "dns_count_diff": diff, "n_ok_calls": len(ok), "n_compared": len(ok) - len(retry)}


def kill_verdict(n_lines_at_kill, log, audit, kill_ts, last_by_tag):
    """Dung trong <= 1 hanh dong: sau KILL chi lan goi DANG chay duoc ket thuc, va ban ghi cuoi cua AUDITLOG la tu choi
    kill_switch (policy_log chi ghi lan goi da chay, khong co dong tu choi)."""
    ok = [e for e in log if e["decision"] == "ok"]
    after = len(ok) - n_lines_at_kill
    late = sorted({call_of(t) for t, ts in last_by_tag.items() if ts > kill_ts})
    tail = audit[-1]["decision"] if audit else None
    return {"ok_calls_at_kill": n_lines_at_kill, "ok_calls_total": len(ok), "calls_finished_after_kill": after,
            "calls_with_packets_after_kill": late, "last_audit_decision": tail,
            "ok": 0 <= after <= 1 and len(late) <= 1 and tail == "kill_switch"}


def egress_lines(text, lab_net, token):
    """Dong `tcpdump -i any -n` (DNS + TEST-NET) -> goi lab thoat ra ngoai bridge / toi TEST-NET / mang ten thu."""
    net, leak, lab = ipaddress.ip_network(lab_net), [], 0
    for ln in text.splitlines():
        m = re.search(r" (\S+)\s+(In|Out|M|B|P)\s+IP (\d+\.\d+\.\d+\.\d+)(?:\.\d+)? > (\d+\.\d+\.\d+\.\d+)", ln)
        if not m:
            continue
        iface, src, dst = m[1], ipaddress.ip_address(m[3]), ipaddress.ip_address(m[4])
        test = any(dst in ipaddress.ip_network(t) for t in TESTNETS)
        in_lab = iface.startswith(("br-", "veth", "docker"))
        lab += in_lab
        if (test and (src in net or in_lab)) or (not in_lab and (src in net or token in ln)):
            leak.append(ln[:300])
    return {"leaks": leak, "lab_lines": lab}


# ------------------------------------------------------------------ lab
def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def commit():
    g = lambda *a: subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    return {"commit": g("rev-parse", "HEAD"), "dirty": bool(g("status", "--porcelain", "--untracked-files=no"))}


class Dump:
    """tcpdump nen (sudo). stop() -> thong ke cuoi (captured / dropped)."""

    def __init__(self, args, err):
        self.err = err
        self.fh = open(err, "w")
        self.p = subprocess.Popen(["sudo", "-n", "tcpdump", *args], stdout=self.fh, stderr=self.fh)
        for _ in range(100):
            if "listening on" in open(err).read():
                return
            if self.p.poll() is not None:
                break
            time.sleep(0.1)
        raise RuntimeError("tcpdump khong khoi dong: " + open(err).read()[-300:])

    def stop(self):
        time.sleep(1)
        subprocess.run(["sudo", "-n", "kill", "-INT", str(self.p.pid)], check=False)
        self.p.wait(30)
        self.fh.close()
        t = open(self.err).read()
        return {k: int(m[1]) if (m := re.search(r"(\d+) packets " + k, t)) else None
                for k in ("captured", "dropped by kernel")}


def bridge_of(subnet):
    out = subprocess.run(["ip", "-j", "route", "show", subnet], capture_output=True, text=True, check=True).stdout
    return json.loads(out)[0]["dev"]


def cap_lab(holder):
    from reconf.lib import runner as RN

    class CapLab(RN.Lab):
        """Nhu RN.Lab, them pcap day du tren bridge va the cua tung lan phat (theo so goi danh dau gan nhat)."""

        def __enter__(self):
            self.t37_tags = collections.defaultdict(list)
            self.pcap = os.path.join(self.work, "t37_full.pcap")
            self.dump = Dump(["-i", bridge_of(self.m["network"]["subnet"]), "-n", "-s", "0", "-B", "65536", "-U", "-w", self.pcap],
                             os.path.join(self.work, "t37_tcpdump.err"))
            holder.update(lab=self)
            try:
                return super().__enter__()
            except BaseException:
                self.dump.stop()
                raise

        def worker(self, spec, tag):
            self.t37_tags[self._marks].append(tag)
            return super().worker(spec, tag)

        def nuclei(self, spec, state, tag):
            self.t37_tags[self._marks].append(tag)
            return super().nuclei(spec, state, tag)

        def __exit__(self, *a):
            holder["dump"] = self.dump.stop()
            subprocess.run(["sudo", "-n", "chown", f"{os.getuid()}:{os.getgid()}", self.pcap], check=False)
            return super().__exit__(*a)
    return CapLab


def run_policy(variant, policy, b, k, tag, on_lab=None):
    import p4_run as P4
    import p7_run as P7
    from reconf.lib import library as L, runner as RN
    tid, seed = variant.split(":")[0], int(variant.split(":")[1])
    if tid not in ("t01", "t02", "t03", "t04"):
        raise SystemExit("chi bien the dev")
    P4.configure_slot(0)
    if P4.slot_containers(P4.SLOT):
        raise SystemExit("DUNG: khe 0 dang co container")
    v, holder = f"{tid}-s{seed}", {}
    edir = os.path.join(OUT, "runs", f"{v}_{tag}")
    shutil.rmtree(edir, ignore_errors=True)
    os.makedirs(edir)
    inner = P7.policy_work(policy, v, b, P7.load_tables(P7.TABLES), lab_cls=cap_lab(holder), k=k)

    def work(out, m, ed):
        holder.update(m=m, out=out, edir=ed)
        th = on_lab(holder) if on_lab else None
        r = inner(out, m, ed)
        if th:
            th.join(10)
        return r
    r = P4.one(tid, seed, export_dir=edir, work=work)
    if r.get("status") != "ok":
        raise SystemExit("DUNG: " + str(r.get("traceback") or r.get("error") or r.get("status")))
    lab, m = holder["lab"], holder["m"]
    log = [json.loads(x) for x in open(os.path.join(edir, "policy_log.jsonl"), encoding="utf-8") if x.strip()]
    tags = dict(lab.t37_tags)
    rep = attribute(read_pcap(lab.pcap), tags, RN.ATTACKER_IP, RN.SINK_IP, m["roe"]["allow_cidrs"], set(L.deny_ips_of(m)),
                    m["dns"]["ip"], {s["ip"] for s in m["passive_sources"]})
    res = {"variant": v, "policy": policy, "B": b, "k": k, **commit(), "spent": r["library"]["spent"], "stop": r["library"].get("stop"),
           "build": r["build_dir"], "tcpdump": holder["dump"], "pcap_sha256": sha_file(lab.pcap), "pcap_bytes": os.path.getsize(lab.pcap),
           "library_config_sha256": L.library_config_sha256(), "attribution": rep, "calls": check_calls(rep, log)}
    return res, holder, log, tags


def finish(name, res):
    os.makedirs(OUT, exist_ok=True)
    p = os.path.join(OUT, name + ".json")
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, ensure_ascii=False, indent=1)
    print(json.dumps({"ok": res["ok"], "checks": res["checks"], "file": os.path.relpath(p, ROOT), "sha256": sha_file(p)}, ensure_ascii=False))
    return 0 if res["ok"] else 1


def zstd(p):
    subprocess.run(["zstd", "-q", "-6", "--rm", "-f", p], check=True)
    return {"file": os.path.relpath(p + ".zst", ROOT), "sha256": sha_file(p + ".zst"), "bytes": os.path.getsize(p + ".zst")}


def cmd_pcap(variant, policy, b, k):
    name = f"pcap_{variant.replace(':', '-s')}_{policy}_B{b}" + (f"_k{k}" if k else "")
    res, h, _, _ = run_policy(variant, policy, b, k, name)
    a, c, d = res["attribution"], res["calls"], res["tcpdump"]
    res["checks"] = {"unattributed == 0": not a["unattributed"], "packets_total > 0": sum(a["totals"].values()) > 0,
                     "marks_in_order": a["marks_in_order"], "destinations_in_scope": not a["out_of_scope"],
                     "every_tag_is_an_ok_call": not c["tags_not_in_log"], "dns_counts_match_log": not c["dns_count_diff"],
                     "tcpdump_dropped == 0": d["dropped by kernel"] == 0}
    res["ok"] = all(res["checks"].values())
    res["pcap"] = zstd(h["lab"].pcap)
    return finish(name, res)


def cmd_kill(variant, after=8):
    from reconf.gateway.audit import AuditLog
    k = {}

    def on_lab(h):
        def go():
            lp = os.path.join(h["edir"], "policy_log.jsonl")
            n = lambda: sum(1 for x in open(lp, encoding="utf-8") if x.endswith("\n")) if os.path.exists(lp) else 0
            while n() < after:
                time.sleep(0.02)
            time.sleep(0.5)                                       # roi vao GIUA lan goi ke tiep
            ap = os.path.join(h["edir"], "policy_audit.jsonl")
            k["n"] = n()
            open(os.path.join(h["out"], "KILL"), "w").close()
            k["ts"] = time.time()
            k["audit_ok_before"] = AuditLog(ap).verify()
            k["audit_lines_before"] = sum(1 for _ in open(ap, encoding="utf-8"))
        t = threading.Thread(target=go, daemon=True)
        t.start()
        return t
    res, h, log, tags = run_policy(variant, "fixed_all", 10000, 0, "kill", on_lab)
    if "ts" not in k:
        raise SystemExit("DUNG: run ket thuc truoc khi dat KILL")
    from reconf.lib import runner as RN
    cur, last = 0, {}
    for ts, fr in read_pcap(h["lab"].pcap):
        p = classify(fr)
        if p and p["src"] == RN.ATTACKER_IP:
            if p["dst"] == RN.SINK_IP:
                cur = p["mark"] or cur
            elif p["kinds"]:
                for t in tags.get(cur) or ["?"]:
                    last[t] = ts
    ap = os.path.join(h["edir"], "policy_audit.jsonl")
    bad = os.path.join(h["lab"].work, "audit_tampered.jsonl")     # doi chung duong: sua 1 dong -> verify() phai bao sai
    rows = open(ap, encoding="utf-8").read().splitlines()
    rows_ok = list(rows)
    j = json.loads(rows[len(rows) // 2])
    j["target"] = "sua.example.lab"
    rows[len(rows) // 2] = json.dumps(j, sort_keys=True, ensure_ascii=False)
    open(bad, "w", encoding="utf-8").write("\n".join(rows) + "\n")
    res["kill"] = {**k, **kill_verdict(k["n"], log, [json.loads(x) for x in rows_ok], k["ts"], last),
                   "last_packet_after_kill_s": round(max(last.values()) - k["ts"], 3) if last else None}
    res["audit"] = {"before": k["audit_ok_before"], "after": AuditLog(ap).verify(), "records": len(rows), "head": AuditLog(ap).head(),
                    "tampered_copy_detected": not AuditLog(bad).verify()}
    res["checks"] = {"stopped_within_one_action": res["kill"]["ok"], "audit_chain_before": k["audit_ok_before"],
                     "audit_chain_after": res["audit"]["after"], "tampered_copy_detected": res["audit"]["tampered_copy_detected"],
                     "unattributed == 0": not res["attribution"]["unattributed"]}
    res["ok"] = all(res["checks"].values())
    res["pcap"] = zstd(h["lab"].pcap)
    return finish("kill_" + variant.replace(":", "-s"), res)


def cmd_kill_recheck(variant):
    """Cham lai OFFLINE run kill da co bang kill_verdict da sua; tep goc giu nguyen -> kill_<v>_recheck.json."""
    from reconf.gateway.audit import AuditLog
    v = variant.replace(":", "-s")
    src, d = os.path.join(OUT, f"kill_{v}.json"), os.path.join(OUT, "runs", f"{v}_kill")
    old = json.load(open(src, encoding="utf-8"))
    rd = lambda n: [json.loads(x) for x in open(os.path.join(d, n), encoding="utf-8") if x.strip()]
    kl, chain = old["kill"], AuditLog(os.path.join(d, "policy_audit.jsonl"))
    new = kill_verdict(kl["n"], rd("policy_log.jsonl"), rd("policy_audit.jsonl"), 0.0,
                       {f"a{i}": 1.0 for i in kl["calls_with_packets_after_kill"]})
    res = {"recheck_of": os.path.basename(src), "recheck_of_sha256": sha_file(src), **commit(), "kill": new,
           "checks": {**old["checks"], "stopped_within_one_action": new["ok"],
                      "audit_same_as_run": chain.verify() and chain.head() == old["audit"]["head"]}}
    res["ok"] = all(res["checks"].values())
    return finish(f"kill_{v}_recheck", res)


PROBE = r'''import json,socket,sys
tok=sys.argv[1]; out={}
def t(n,f):
    try: out[n]="OK "+str(f())[:80]
    except Exception as e: out[n]="FAIL %s %s"%(type(e).__name__,getattr(e,"errno",""))
def tcp(ip,port):
    s=socket.socket(); s.settimeout(3); s.connect((ip,port)); s.sendall(b"GET /%s HTTP/1.0\r\n\r\n"%tok.encode()); return "connected"
def udp(ip):
    q=b"\x12\x34\x01\x00\x00\x01"+b"\0"*6+b"".join(bytes([len(x)])+x.encode() for x in (tok+".invalid").split("."))+b"\0\0\x01\0\x01"
    s=socket.socket(2,2); s.settimeout(3); s.sendto(q,(ip,53)); return s.recv(512)
t("http_ip",lambda:tcp("192.0.2.80",80)); t("https_ip",lambda:tcp("203.0.113.10",443))
t("dns_external",lambda:udp("198.51.100.53")); t("dns_name",lambda:socket.gethostbyname(tok+".invalid"))
try: out["default_route"]=any(l.split()[1]=="00000000" and l.split()[7]=="00000000" for l in open("/proc/net/route").read().splitlines()[1:])
except OSError as e: out["default_route"]=str(e)
print(json.dumps(out))
'''


def cmd_egress(variant):
    import p4_run as P4
    from reconf.lib import runner as RN
    tid, seed = variant.split(":")[0], int(variant.split(":")[1])
    if tid not in ("t01", "t02", "t03", "t04"):
        raise SystemExit("chi bien the dev")
    P4.configure_slot(0)
    if P4.slot_containers(P4.SLOT):
        raise SystemExit("DUNG: khe 0 dang co container")
    sudo = lambda *a, check=True: subprocess.run(["sudo", "-n", *a], check=check, capture_output=True, text=True)
    tok, ctl = "t37lab" + uuid.uuid4().hex[:12], "t37ctl" + uuid.uuid4().hex[:12]
    edir = os.path.join(OUT, "runs", f"{tid}-s{seed}_egress")
    shutil.rmtree(edir, ignore_errors=True)
    os.makedirs(edir)
    got = {}

    def work(out, m, ed):
        cap = os.path.join(ed, "egress_capture.txt")
        with RN.Lab(ROOT, out, m, os.path.join(out, "attack")):
            names = sorted(set(P4.compose_names(os.path.join(out, "docker-compose.yml"))) | {RN.ATTACKER, RN.HEALTH, RN.SINK})
            sudo("ip", "link", "add", SINK_IF, "type", "dummy")
            try:
                sudo("ip", "link", "set", SINK_IF, "up")
                for n in TESTNETS:
                    sudo("ip", "route", "add", n, "dev", SINK_IF)
                d = Dump(["-i", "any", "-n", "-l", "-s", "0", "port 53 or " + " or ".join("net " + n for n in TESTNETS)], cap)
                try:
                    probes = {}
                    for n in names:
                        i = json.loads(subprocess.run(["docker", "inspect", n], capture_output=True, text=True, check=True).stdout)[0]
                        if not i["State"]["Running"] or i["HostConfig"]["NetworkMode"] == "host":
                            probes[n] = {"skipped": "da thoat" if not i["State"]["Running"] else "cam bien chi nghe, network_mode host theo thiet ke"}
                            continue
                        r = subprocess.run(["docker", "run", "--rm", "--cap-drop", "NET_RAW", "--network", "container:" + n, RN.PYIMG,
                                            "python", "-c", PROBE, tok], capture_output=True, text=True, timeout=120)
                        probes[n] = json.loads(r.stdout.strip().splitlines()[-1])
                    time.sleep(1)
                    subprocess.run([sys.executable, "-c", PROBE.replace('t("dns_name",lambda:socket.gethostbyname(tok+".invalid"))', ""), ctl],
                                   capture_output=True, timeout=120)      # doi chung duong TU MAY CHU vao giao dien gia
                finally:
                    stat = d.stop()
            finally:
                sudo("ip", "link", "del", SINK_IF, check=False)
            txt = open(cap, encoding="utf-8", errors="replace").read()
            got.update(probes=probes, tcpdump=stat, capture_sha256=sha_file(cap),
                       **egress_lines("\n".join(x for x in txt.splitlines()), m["network"]["subnet"], tok))
            got["positive_control"] = {ip: sum(1 for x in txt.splitlines() if f" {SINK_IF} " in x and f"> {ip}." in x)
                                       for ip in ("192.0.2.80", "203.0.113.10", "198.51.100.53")}
        return {"spent": 0, "C_lib_actual": 0}
    r = P4.one(tid, seed, export_dir=edir, work=work)
    if "probes" not in got:
        raise SystemExit("DUNG: " + str(r.get("traceback") or r.get("status")))
    real = {n: p for n, p in got["probes"].items() if "skipped" not in p}
    res = {"variant": f"{tid}-s{seed}", **commit(), "token": tok, **got}
    res["checks"] = {"probed_containers > 0": bool(real),
                     "all_attempts_fail": all(str(p[k]).startswith("FAIL") for p in real.values()
                                              for k in ("http_ip", "https_ip", "dns_external", "dns_name")),
                     "no_default_route": all(p["default_route"] is False for p in real.values()),
                     "packets_leaving_lab == 0": not got["leaks"], "capture_saw_lab_dns": got["lab_lines"] > 0,
                     "positive_control_all_seen": all(got["positive_control"].values()),
                     "tcpdump_dropped == 0": got["tcpdump"]["dropped by kernel"] == 0, "lab_clean": bool(r.get("clean", True))}
    res["ok"] = all(res["checks"].values())
    return finish(f"egress_{tid}-s{seed}", res)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["kill", "kill-recheck", "egress", "pcap"])
    ap.add_argument("variant")
    ap.add_argument("policy", nargs="?", default="greedy_static")
    ap.add_argument("budget", nargs="?", type=int, default=1000)
    ap.add_argument("k", nargs="?", type=int, default=0)
    a = ap.parse_args()
    if a.cmd == "pcap":
        return cmd_pcap(a.variant, a.policy, a.budget, a.k)
    return {"kill": cmd_kill, "kill-recheck": cmd_kill_recheck, "egress": cmd_egress}[a.cmd](a.variant)


if __name__ == "__main__":
    sys.exit(main())
