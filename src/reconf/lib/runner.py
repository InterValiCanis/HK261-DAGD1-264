"""Chay thu vien action tren topology dang song: container attacker, Gateway (ngan sach CUNG theo c_max),
chinh sach fixed / fixed_fill (fixed_all = fixed voi B du lon), do chi phi THUC phia muc tieu cho tung action.

Do chi phi thuc (phia muc tieu, KHONG dung so dem cua client):
  HTTP  : dong access log cua proxy co client = IP attacker  +  request HTTP ro toi IP app truy cap truc tiep
          (bat goi tren bridge lab, scripts/bridge_sniffer.py)
  DNS   : dong query log cua CoreDNS lab tu IP attacker
  cong / TLS : so SYN (4-tuple duy nhat) tu attacker tren bridge lab trong cua so action
Thong tin topology (IP proxy, IP app truc tiep) CHI dung cho do dac o day, KHONG dua vao policy/tien dieu kien.
"""
import json, os, subprocess, time

from reconf.schema import Action
from reconf.gateway.gateway import Gateway
from reconf.lib import library as L, resources as RS

ATTACKER = "v2_attacker"
SNIFFER = "v2_sniffer"
SINK = "v2_sink"
ATTACKER_IP = "10.10.250.5"
SINK_IP = "10.10.250.9"            # NGOAI target_cidr: chi nhan goi danh dau cua bo dem (cam bien BPF /24 khong thay)
PYIMG = "python@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612"
NUCLEI_IMAGE = "projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"


def sh(args, check=True, **kw):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check, **kw)


class Lab:
    """Container attacker + sniffer; do dac phia muc tieu."""

    def __init__(self, root, build_dir, m, workdir):
        self.root, self.build, self.m, self.work = root, build_dir, m, workdir
        os.makedirs(workdir, exist_ok=True)
        self.proxy_log = os.path.join(build_dir, "logs", "proxy", "access.log")
        self.events = os.path.join(workdir, "bridge_events.log")
        self.proxy_ip = m["proxy"]["ip"]
        self.direct_ips = {h["ip"] for h in m["hosts"] if h["net"] == "front"}
        self.passive = {s["kind"]: s for s in m["passive_sources"]}
        self._proxy_off = 0
        self._ev_off = 0
        self._dns_lines = 0

    def __enter__(self):
        sh(["docker", "rm", "-f", ATTACKER, SNIFFER, SINK], check=False)
        open(self.events, "w").close()
        self._marks = 0
        sh(["docker", "run", "-d", "--name", SINK, "--network", "range_net", "--ip", SINK_IP, PYIMG,
            "sleep", "infinity"])
        hosts = [f"{s['ip']} {s['fqdn']}" for s in self.m["passive_sources"]]   # nguon thu dong: dia chi cong khai
        sh(["docker", "run", "-d", "--name", ATTACKER, "--network", "range_net", "--ip", ATTACKER_IP,
            "--dns", self.m["dns"]["ip"]] + sum((["--add-host", h.split()[1] + ":" + h.split()[0]] for h in hosts), [])
           + ["-v", os.path.join(self.root, "scripts") + ":/w:ro", "-v", self.work + ":/o", PYIMG, "sleep", "infinity"])
        sh(["docker", "run", "-d", "--name", SNIFFER, "--network", "host", "--cap-add", "NET_RAW", "--cap-add",
            "NET_ADMIN", "-v", os.path.join(self.root, "scripts") + ":/w:ro", "-v", self.work + ":/o", PYIMG,
            "python", "/w/bridge_sniffer.py", self.m["network"]["subnet"].split("/")[0], ATTACKER_IP, SINK_IP,
            "/o/bridge_events.log"])
        for _ in range(50):
            if os.path.getsize(self.events) > 0:
                break
            time.sleep(0.2)
        self._barrier()
        self.mark()
        return self

    def __exit__(self, *a):
        sh(["docker", "rm", "-f", ATTACKER, SNIFFER, SINK], check=False)

    def routes(self):
        return sh(["docker", "exec", ATTACKER, "ip", "route"]).stdout

    # ---- do dac
    def _dns_log(self):
        r = sh(["docker", "logs", "v2_dns"], check=False)
        return [ln for ln in (r.stdout + r.stderr).splitlines() if ATTACKER_IP in ln and "] " in ln]

    def mark(self):
        self._proxy_off = os.path.getsize(self.proxy_log) if os.path.exists(self.proxy_log) else 0
        self._ev_off = os.path.getsize(self.events)
        self._dns_lines = len(self._dns_log())

    def _read_from(self, path, off):
        if not os.path.exists(path):
            return [], off
        with open(path, "rb") as fh:
            fh.seek(off)
            data = fh.read()
        cut = data.rfind(b"\n") + 1
        return data[:cut].decode("utf-8", "replace").splitlines(), off + cut

    def _barrier(self, timeout=30):
        """Goi danh dau UDP attacker -> sink; doi bo dem ghi 'M n' (da xu ly MOI goi truoc do, theo thu tu)."""
        self._marks += 1
        n = self._marks
        sh(["docker", "exec", ATTACKER, "python", "-c",
            f"import socket;socket.socket(2,2).sendto(b'MARK{n}',('{SINK_IP}',9))"])
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            with open(self.events, "rb") as fh:
                fh.seek(self._ev_off)
                if (f"M {n}" + chr(10)).encode() in fh.read():
                    return True
            time.sleep(0.05)
        raise RuntimeError(f"bo dem goi khong thay danh dau {n}")

    def measure(self, group, settle=0.3):
        """Don vi thuc phia muc tieu tu mark() den gio; dong thoi dat lai mark."""
        time.sleep(settle)                                      # access log proxy ghi sau khi tra phan hoi
        self._barrier()
        plines, self._proxy_off = self._read_from(self.proxy_log, self._proxy_off)
        http_proxy = sum(1 for ln in plines if _client_of(ln) == ATTACKER_IP)
        elines, self._ev_off = self._read_from(self.events, self._ev_off)
        syn = {tuple(x.split()[1:4]) for x in elines if x.startswith("S ")}
        http_direct = sum(1 for x in elines if x.startswith("H ") and x.split()[1] in self.direct_ips)
        dns_pkts = sum(1 for x in elines if x.startswith("D "))
        dns_log = None
        if group == "dns":
            cur = len(self._dns_log())
            dns_log, self._dns_lines = cur - self._dns_lines, cur
        units = http_proxy + http_direct
        if group in ("ports", "tls"):
            units += len(syn)
        units += dns_log if dns_log is not None else dns_pkts
        return {"units": units, "http_proxy": http_proxy, "http_direct": http_direct, "syn": len(syn),
                "dns_pkts": dns_pkts, "dns_log": dns_log}

    # ---- thuc thi
    def worker(self, spec, tag):
        sp, rp = f"{tag}.spec.json", f"{tag}.res.json"
        with open(os.path.join(self.work, sp), "w", encoding="utf-8") as fh:
            json.dump(spec, fh)
        sh(["docker", "exec", ATTACKER, "python", "/w/attack_worker.py", "/o/" + sp, "/o/" + rp])
        with open(os.path.join(self.work, rp), encoding="utf-8") as fh:
            out = json.load(fh)
        os.remove(os.path.join(self.work, sp))
        os.remove(os.path.join(self.work, rp))
        return out

    def nuclei(self, spec, state, tag):
        hosts = os.path.join(self.work, f"{tag}.hosts")
        with open(hosts, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("127.0.0.1 localhost\n")
            for n, v in sorted(state.resolved().items()):
                fh.write(f"{sorted(v['ips'])[0]} {n}\n")
        tdir = os.path.join(RS.NUCLEI_ALLOW_DIR, spec["group"])
        cmd = ["docker", "run", "--rm", "--network", "container:" + ATTACKER, "-v", tdir + ":/templates:ro",
               "-v", hosts + ":/etc/hosts:ro", NUCLEI_IMAGE, "-u", spec["url"], "-t", "/templates/", "-dr", "-ni",
               "-retries", "0", "-duc", "-jsonl", "-silent", "-nc", "-timeout", "5", "-no-mhe"]
        t0 = time.monotonic()
        r = sh(cmd, check=False, timeout=1800)
        os.remove(hosts)
        findings = []
        for ln in r.stdout.splitlines():
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            findings.append({"template": d.get("template-id"), "matcher": d.get("matcher-name"),
                             "matched": d.get("matched-at") or d.get("url"), "tags": (d.get("info") or {}).get("tags"),
                             "resp": parse_raw_response(d.get("response"))})
        return {"result": findings, "sent": None, "seconds": round(time.monotonic() - t0, 3),
                "rc": r.returncode, "stderr": r.stderr[-400:]}


def _client_of(line):
    try:
        d = json.loads(line)
    except ValueError:
        return None
    if "client" in d:
        return d["client"]                                           # nginx range_json
    if "ClientHost" in d:
        return d["ClientHost"]                                       # traefik
    return (d.get("request") or {}).get("remote_ip")                 # caddy


def parse_raw_response(raw):
    import hashlib
    if not raw:
        return {"status": None}
    head, _, body = raw.partition("\r\n\r\n")
    if not _:
        head, _, body = raw.partition("\n\n")
    lines = head.splitlines()
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return {"status": None}
    hdrs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    b = body.encode("utf-8", "surrogateescape")
    return {"status": status, "headers": hdrs, "location": hdrs.get("location"),
            "body_sha256": hashlib.sha256(b).hexdigest(), "length": len(b), "body_head": body[:65536]}


# ---------------------------------------------------------------- vong chinh sach
def scope_target(action, target, m):
    if action in L.PASSIVE:
        return next(s["fqdn"] for s in m["passive_sources"] if s["kind"] == ("ct" if action == "ct_log_query" else "pdns"))
    if "://" in target:
        return L.split_okey(target)[1]
    if action in ("tls_san", "vhost_enum"):
        return target.rsplit(":", 1)[0]
    return target


def run_policy(lab, state, m, budget, policy="fixed", log_path=None, max_passes=4, only=None):
    """fixed: dung o lan Gateway tu choi DAU TIEN. fixed_fill: bo qua action khong vua roi di tiep.
    Thu tu chuan: L.ORDER, lap toi diem bat dong (<= max_passes vong)."""
    roe = m["roe"]
    gw = Gateway(roe["allow_domains"], roe["allow_cidrs"], budget={"requests": budget},
                 killfile=os.path.join(lab.build, "KILL"), passive_sources=roe["passive_sources"])
    log = []
    stop = None
    for _ in range(max_passes):
        progressed = False
        for a in L.ORDER:
            if only and a not in only:
                continue
            for t in L.targets(state, a):
                p = L.params(state, a, t)
                act = Action(name=a, adapter="lib", target=scope_target(a, t, m), params=p)
                d = gw.authorize(act)
                if not d.allow:
                    state.done.add((a, t))
                    log.append({"i": len(log), "action": a, "num": L.NUM[a], "target": t, "decision": d.reason,
                                "c_max": L.c_max(p), "spent_before": gw.spent["requests"]})
                    if policy == "fixed":
                        stop = d.reason
                        break
                    continue
                entry = execute(lab, state, a, t, p, gw, len(log))
                log.append(entry)
                progressed = True
                if log_path:
                    with open(log_path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(entry, default=list) + "\n")
            if stop:
                break
        if stop or not progressed:
            break
    return log, gw.spent["requests"], stop


def execute(lab, state, a, t, p, gw, i):
    state.step = i
    pl = L.plan(state, a, t, p, {"passive": lab.passive})
    before = set(state.facts)
    lab.mark()
    t0 = time.monotonic()
    if pl.kind == "worker":
        out = lab.worker(pl.spec, f"a{i}")
    else:
        out = lab.nuclei(pl.spec, state, f"a{i}")
    wall = round(time.monotonic() - t0, 3)
    meas = lab.measure(L.GROUP[a] if a not in L.PASSIVE else "passive")
    pl.apply(out["result"])
    state.done.add((a, t))
    actual = 1 if a in L.PASSIVE else meas["units"]       # thu dong: 1 request toi nguon thu dong (0 phia muc tieu)
    gw.charge({"requests": actual})
    new = sorted(set(state.facts) - before)
    return {"i": i, "action": a, "num": L.NUM[a], "target": t, "decision": "ok", "c_max": L.c_max(p),
            "client_sent": out.get("sent"), "actual": actual, "target_units": meas["units"], "measure": meas,
            "cap_hit": out.get("cap_hit"), "target_down": out.get("target_down"), "wall_s": wall,
            "new_facts": [list(k) for k in new],
            "spent_after": gw.spent["requests"]}
