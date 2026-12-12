"""Chay thu vien action tren topology dang song: container attacker, Gateway (ngan sach CUNG theo c_max),
chinh sach fixed / fixed_fill (fixed_all = fixed voi B du lon), do chi phi THUC phia muc tieu cho tung action.

Do chi phi thuc (phia muc tieu, KHONG dung so dem cua client):
  HTTP  : dong access log cua proxy co client = IP attacker  +  request HTTP ro toi IP app truy cap truc tiep
          (bat goi tren bridge lab, scripts/bridge_sniffer.py)
  DNS   : dong query log cua CoreDNS lab tu IP attacker
  cong / TLS : so SYN (4-tuple duy nhat) tu attacker tren bridge lab trong cua so action
Thong tin topology (IP proxy, IP app truc tiep) CHI dung cho do dac o day, KHONG dua vao policy/tien dieu kien.
"""
import hashlib, json, os, subprocess, time

from reconf.schema import Action
from reconf.gateway.gateway import Gateway
from reconf.actions import nuclei_guard as NG
from reconf.lib import hostenv as HE, library as L, ratecheck as RC, resources as RS
from reconf.lib.slot import Slot, slot_of
from reconf import classify as C

# Ten/IP cua cong cu lab SUY RA tu khe (reconf.lib.slot); configure(slot) doi toan bo khi chay o khe k.
# SINK_IP: NGOAI target_cidr, chi nhan goi danh dau cua bo dem (cam bien BPF /24 khong thay).
# HEALTH: kiem hoi phuc muc tieu (cong suc khoe) - KHONG tinh vao chi phi (client != attacker).
# SOURCE_ROLE: nguon KHONG thuoc chinh sach (moi truong/do dac) bi loai khoi chi phi, do phu route va canh bao.
SLOT = ATTACKER = SNIFFER = SINK = HEALTH = DNS_CONTAINER = NETWORK = None
ATTACKER_IP = SINK_IP = HEALTH_IP = None
SOURCE_ROLE = {}


def configure(slot):
    global SLOT, ATTACKER, SNIFFER, SINK, HEALTH, DNS_CONTAINER, NETWORK, ATTACKER_IP, SINK_IP, HEALTH_IP, SOURCE_ROLE
    SLOT = slot if isinstance(slot, Slot) else Slot(slot)
    ATTACKER, SNIFFER, SINK, HEALTH = (SLOT.c(x) for x in ("attacker", "sniffer", "sink", "health"))
    DNS_CONTAINER, NETWORK = SLOT.c("dns"), SLOT.net
    ATTACKER_IP, SINK_IP, HEALTH_IP = (SLOT.role_ip(x) for x in ("attacker", "sink", "health"))
    SOURCE_ROLE = SLOT.roles()
    return SLOT


configure(0)


def source_role(ip):
    return SOURCE_ROLE.get(ip, "other")


def alert_role(r):
    """Vai tro cua canh bao: theo src; neu src khong thuoc vai tro nao (vd canh bao tren PHAN HOI cua muc tieu,
    'GPL WEB_SERVER 403 Forbidden' src=muc tieu -> dst=client) thi theo dst."""
    role = source_role(r.get("src_ip"))
    return role if role != "other" else source_role(r.get("dest_ip"))


def count_policy_http(lines):
    """So dong access log proxy (nginx/traefik/caddy JSON) co client = attacker. Health/oracle/prober bi loai."""
    return sum(1 for ln in lines if _client_of(ln) == ATTACKER_IP)


def unknown_source_alerts(eve_lines, limit=50):
    """Chi tiet canh bao Suricata co IP nguon KHONG thuoc vai tro da biet (de truy nguon)."""
    out = []
    for ln in eve_lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if r.get("event_type") == "alert" and alert_role(r) == "other":
            a = r.get("alert") or {}
            out.append({"ts": r.get("timestamp"), "src": f"{r.get('src_ip')}:{r.get('src_port')}",
                        "dst": f"{r.get('dest_ip')}:{r.get('dest_port')}", "proto": r.get("proto"),
                        "app_proto": r.get("app_proto"), "sid": a.get("signature_id"), "signature": a.get("signature"),
                        "category": a.get("category")})
    return out[:limit]


def rate_max_1s(elines):
    """Toc do THUC phia mang (bo bat goi, dau thoi gian cuoi dong): so don vi lon nhat trong MOI cua so 1 s.
    Don vi/s = max(SYN, HTTP) + DNS (moi request HTTP Connection: close = 1 SYN; probe cong/TLS = 1 SYN;
    Nuclei giu ket noi -> dem dong HTTP). Dong khong co dau thoi gian (dinh dang cu) -> None.
    Logic chung: reconf.lib.ratecheck (SYN phat lai cung ket noi chi tinh 1 lan)."""
    return RC.max_1s(elines)


def split_alerts_by_source(eve_lines):
    """Canh bao Suricata (eve.json, event_type=alert) tach theo vai tro IP nguon; chi 'attacker' la cua chinh sach."""
    out = {}
    for ln in eve_lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if r.get("event_type") != "alert":
            continue
        role = alert_role(r)
        out[role] = out.get(role, 0) + 1
    return out
MAX_ENV_RETRY = 2
RECOVER_TIMEOUT = 300
PYIMG = "python@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612"
NUCLEI_IMAGE = "projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"


def sh(args, check=True, **kw):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check, **kw)


class Lab:
    """Container attacker + sniffer; do dac phia muc tieu."""

    def __init__(self, root, build_dir, m, workdir):
        self.root, self.build, self.m, self.work = root, build_dir, m, workdir
        if slot_of(m).k != SLOT.k:
            configure(slot_of(m))            # mot tien trinh = mot khe; ten/IP cong cu theo khe cua manifest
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
        sh(["docker", "rm", "-f", ATTACKER, SNIFFER, SINK, HEALTH], check=False)
        open(self.events, "w").close()
        self._marks = 0
        sh(["docker", "run", "-d", "--name", SINK, "--network", NETWORK, "--ip", SINK_IP, "--cap-drop", "NET_RAW",
            *HE.user_args(), PYIMG,
            "sleep", "infinity"])
        sh(["docker", "run", "-d", "--name", HEALTH, "--network", NETWORK, "--ip", HEALTH_IP, "--cap-drop", "NET_RAW",
            *HE.user_args(),
            "--dns", self.m["dns"]["ip"], "--ulimit", "core=1", "-v", os.path.join(self.root, "scripts") + ":/w:ro",
            PYIMG, "sleep", "infinity"])
        hosts = [f"{s['ip']} {s['fqdn']}" for s in self.m["passive_sources"]]   # nguon thu dong: dia chi cong khai
        # attacker khong dung socket raw -> chay bang user may chu (Linux): file /o/*.res.json thuoc may chu
        # sniffer BAT BUOC root (NET_RAW); file su kien do MAY CHU tao truoc (open(self.events, "w")) nen thuoc may chu
        sh(["docker", "run", "-d", "--name", ATTACKER, "--network", NETWORK, "--ip", ATTACKER_IP, *HE.user_args(),
            "--dns", self.m["dns"]["ip"]] + sum((["--add-host", h.split()[1] + ":" + h.split()[0]] for h in hosts), [])
           + ["-v", os.path.join(self.root, "scripts") + ":/w:ro", "-v", self.work + ":/o", PYIMG, "sleep", "infinity"])
        sh(["docker", "run", "-d", "--name", SNIFFER, "--network", "host", "--cap-add", "NET_RAW", "--cap-add",
            "NET_ADMIN", "-v", os.path.join(self.root, "scripts") + ":/w:ro", "-v", self.work + ":/o", PYIMG,
            "python", "/w/bridge_sniffer.py", self.m["network"]["subnet"].split("/")[0], ATTACKER_IP, SINK_IP,
            "/o/bridge_events.log", str(__import__("ipaddress").ip_network(self.m["network"]["subnet"]).netmask)])
        for _ in range(50):
            if os.path.getsize(self.events) > 0:
                break
            time.sleep(0.2)
        self._barrier()
        self.mark()
        return self

    def __exit__(self, *a):
        sh(["docker", "rm", "-f", ATTACKER, SNIFFER, SINK, HEALTH], check=False)

    # ---- cong suc khoe (phia moi truong: docker state + GET tu container rieng; KHONG vao chinh sach)
    def env_containers(self):
        m = self.m
        return sorted({h["container"] for h in m["hosts"]} | {m["proxy"]["container"], DNS_CONTAINER} |
                      {sc["container"] for sc in m["sidecars"] if sc["kind"] in ("waf", "db")})

    def env_state(self):
        names = self.env_containers()
        r = sh(["docker", "inspect", "-f", "{{.Name}}|{{.State.Status}}|{{.RestartCount}}|{{.State.StartedAt}}"]
               + names, check=False)
        out = {n: ("missing", -1, "") for n in names}
        for ln in r.stdout.splitlines():
            parts = ln.strip().lstrip("/").split("|")
            if len(parts) == 4:
                out[parts[0]] = (parts[1], int(parts[2]), parts[3])
        return out

    def related(self, action, target):
        """Container phuc vu muc tieu cua action (do dac/moi truong; khong dua vao chinh sach)."""
        m = self.m
        px = m["proxy"]["container"]
        by_role = {h["role"]: h for h in m["hosts"]}
        side = {}
        for sc in m["sidecars"]:
            if sc["kind"] in ("waf", "db"):
                side.setdefault(sc["for"], set()).add(sc["container"])

        def of_host(h):
            c = {h["container"]} | side.get(h["role"], set())
            if h.get("expose") == "proxy":
                c.add(px)
            return c

        if action in L.PASSIVE:
            return set()
        t = str(target)
        if "://" in t:
            host = (L.split_okey(t)[1] if hasattr(L, "split_okey") else t.split("://", 1)[1].rsplit(":", 1)[0]).lower()
        else:
            host = t.rsplit(":", 1)[0].lower() if t.count(":") == 1 else t.lower()
        if action in ("dns_brute_small", "dns_brute_large"):
            return {DNS_CONTAINER, px}
        out = set()
        for h in m["hosts"]:
            names = {v["fqdn"] for v in h.get("vhosts", [])} | {d["fqdn"] for d in h.get("dns", [])}
            if host == h["ip"] or host in names:
                out |= of_host(h)
        if host == m["proxy"]["ip"] or not out:
            out.add(px)
            if host == m["proxy"]["ip"]:
                for h in m["hosts"]:
                    if h.get("expose") == "proxy":
                        out |= of_host(h)
        return out & set(self.env_containers())

    def endpoints_of(self, names):
        eps = []
        for h in self.m["hosts"]:
            if h["container"] in names:
                for e in self.m["endpoints"]:
                    if e.get("host_role", e.get("role")) == h["role"] or e.get("container") == h["container"]:
                        eps.append(e)
        if not eps and self.m["proxy"]["container"] in names:
            eps = [e for e in self.m["endpoints"] if e.get("role") == "proxy"][:1]
        return eps

    def http_ok(self, e):
        r = sh(["docker", "exec", HEALTH, "python", "/w/labhttp.py", e["scheme"], e["fqdn"], str(e["port"]), "/"],
               check=False)
        try:
            st = json.loads(r.stdout.strip().splitlines()[-1]).get("status")
        except (ValueError, IndexError):
            st = None
        return st is not None and st not in (502, 503, 504)

    def wait_recovered(self, names, timeout=RECOVER_TIMEOUT):
        t0 = time.monotonic()
        prev = None
        while time.monotonic() - t0 < timeout:
            st = self.env_state()
            cur = {n: st.get(n) for n in names}
            if all(v and v[0] == "running" for v in cur.values()) and cur == prev:
                eps = self.endpoints_of(names)
                if all(self.http_ok(e) for e in eps):
                    return round(time.monotonic() - t0, 1)
            prev = cur
            time.sleep(3)
        return None

    def routes(self):
        return sh(["docker", "exec", ATTACKER, "ip", "route"]).stdout

    # ---- do dac
    def _dns_log(self):
        r = sh(["docker", "logs", DNS_CONTAINER], check=False)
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
        http_proxy = count_policy_http(plines)
        elines, self._ev_off = self._read_from(self.events, self._ev_off)
        syn = RC.parse(elines)["S"]                             # ket noi moi (khu trung theo ISN / cua so 3 s)
        http_direct = sum(1 for x in elines if x.startswith("H ") and x.split()[1] in self.direct_ips)
        dns_pkts = sum(1 for x in elines if x.startswith("D "))
        rate = rate_max_1s(elines)
        gaps = RC.gap_stats(elines)                             # P8: khoang cach giua request phia mang
        dns_log = None
        if group == "dns":
            cur = len(self._dns_log())
            dns_log, self._dns_lines = cur - self._dns_lines, cur
        units = http_proxy + http_direct
        if group in ("ports", "tls"):
            units += len(syn)
        units += dns_log if dns_log is not None else dns_pkts
        return {"units": units, "http_proxy": http_proxy, "http_direct": http_direct, "syn": len(syn),
                "dns_pkts": dns_pkts, "dns_log": dns_log, "rate_max_1s": rate, "gaps": gaps}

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
        tdir = os.path.join(RS.NUCLEI_ALLOW_DIR, spec["group"])
        NG.verify_templates(tdir, RS.nuclei_allowed(spec["group"]))   # chi template trong allowlist, hash khop
        hosts = os.path.join(self.work, f"{tag}.hosts")
        with open(hosts, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("127.0.0.1 localhost\n")
            for n, v in sorted(state.resolved().items()):
                fh.write(f"{sorted(v['ips'])[0]} {n}\n")
        cmd = ["docker", "run", "--rm", "--network", "container:" + ATTACKER, "-v", tdir + ":/templates:ro",
               "-v", hosts + ":/etc/hosts:ro", NUCLEI_IMAGE, "-u", spec["url"], "-t", "/templates/", "-dr", "-ni",
               "-duc", "-jsonl", "-silent", "-nc", "-no-mhe"] + \
            [x for k_, v_ in L.nuclei_flags(spec.get("rate", L.RATE_LIMIT)).items() for x in ("-" + k_, str(v_))]   # ROE vong 2: -rl 19 (2 cum + DNS <= 40/s), payload tuan tu (tat dinh giua may)
        NG.assert_nuclei_safe(cmd)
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
            "body_sha256": hashlib.sha256(b).hexdigest(), "length": len(b), "body_head": body[:C.BODY_CAP],
            "truncated": len(b) > C.BODY_CAP}


# ---------------------------------------------------------------- vong chinh sach
def scope_target(action, target, m):
    if action in L.PASSIVE:
        return next(s["fqdn"] for s in m["passive_sources"] if s["kind"] == ("ct" if action == "ct_log_query" else "pdns"))
    if "://" in target:
        return L.split_okey(target)[1]
    if action in ("tls_san", "vhost_enum"):
        return target.rsplit(":", 1)[0]
    return target


def run_policy(lab, state, m, budget, policy="fixed", log_path=None, max_passes=4, only=None, guard=None, rate=None,
               audit=None, order=None, chooser=None):
    """fixed: dung o lan Gateway tu choi DAU TIEN. fixed_fill: bo qua action khong vua roi di tiep.
    Thu tu chuan: L.ORDER, lap toi diem bat dong (<= max_passes vong).
    guard(): kiem moi truong TRUOC moi action (vd. o C: < 6 GB) -> chuoi ly do thi DUNG ngay (stop = ly do).
    rate: toc do chinh sach chon (don vi/giay), mac dinh tran ROE L.RATE_LIMIT; Gateway tu choi rate > ROE.
    audit: AuditLog (chuoi bam) -> moi quyet dinh (ok/tu choi/dung) ghi 1 dong; neo do NGUOI GOI ghi sau run.
    Thoi gian: decide_s = thoi gian chinh sach + Gateway giua hai lan phat (tach khoi issue_s = thoi gian phat request)."""
    if chooser is not None:
        return run_chooser(lab, state, m, budget, chooser, log_path=log_path, guard=guard, rate=rate, audit=audit)
    rate = L.RATE_LIMIT if rate is None else rate
    roe = m["roe"]
    state._deny |= set(L.deny_ips_of(m))                  # cung danh sach loai tru voi Gateway (gateway = may host)
    gw = Gateway(roe["allow_domains"], roe["allow_cidrs"], deny_ips=L.deny_ips_of(m), budget={"requests": budget},
                 killfile=os.path.join(lab.build, "KILL"), passive_sources=roe["passive_sources"],
                 rate_limit=L.RATE_LIMIT)
    log = []
    stop = None
    t_dec = time.monotonic()

    def _audit(e):
        if audit is not None:
            audit.append(json.loads(json.dumps({k: v for k, v in e.items() if k not in (
                "obs", "measure", "gaps", "state_digest", "pages_digest", "env", "rate")}, default=list)))
    for _ in range(max_passes):
        progressed = False
        for a in (order or L.ORDER):
            if only and a not in only:
                continue
            for t in L.targets(state, a):
                g = guard() if guard else None
                if g:
                    stop = g
                    log.append({"i": len(log), "action": a, "num": L.NUM[a], "target": t, "decision": g,
                                "spent_before": gw.spent["requests"]})
                    _audit(log[-1])
                    break
                p = dict(L.params(state, a, t), rate=rate)
                act = Action(name=a, adapter="lib", target=scope_target(a, t, m), params=p)
                d = gw.authorize(act)
                if not d.allow:
                    L.mark_done(state, a, t)
                    log.append({"i": len(log), "action": a, "num": L.NUM[a], "target": t, "decision": d.reason,
                                "c_max": L.c_max(p), "spent_before": gw.spent["requests"]})
                    _audit(log[-1])
                    if policy == "fixed":
                        stop = d.reason
                        break
                    continue
                decide_s = round(time.monotonic() - t_dec, 4)
                entry = execute(lab, state, a, t, p, gw, len(log))
                entry.setdefault("timing", {})["decide_s"] = decide_s
                t_dec = time.monotonic()
                log.append(entry)
                _audit(entry)
                progressed = True
                if log_path:                        # obs (theo request) chi giu trong bo nho; dia: digest
                    row = {k: v for k, v in entry.items() if k != "obs"}
                    row["obs_n"] = len(entry.get("obs") or [])
                    row["obs_sha"] = hashlib.sha256(json.dumps(entry.get("obs"), default=list).encode()).hexdigest()[:16]
                    with open(log_path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(row, default=list) + "\n")
            if stop:
                break
        if stop or not progressed:
            break
    return log, gw.spent["requests"], stop


def _log_row(log_path, entry):
    if log_path:                            # obs (theo request) chi giu trong bo nho; dia: digest
        row = {k: v for k, v in entry.items() if k != "obs"}
        row["obs_n"] = len(entry.get("obs") or [])
        row["obs_sha"] = hashlib.sha256(json.dumps(entry.get("obs"), default=list).encode()).hexdigest()[:16]
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, default=list) + "\n")


def run_chooser(lab, state, m, budget, chooser, log_path=None, guard=None, rate=None, audit=None):
    """Chinh sach chon TUNG BUOC (reconf.lib.policies): moi buoc lay ung vien kha dung {(a, t)} tu L.targets (chi
    trang thai attacker), chooser.pick -> (a, t) hoac None (dung). Gateway tu choi: chooser.prefix -> dung ngay (tuong
    thich tien to); nguoc lai bo ung vien do, di tiep (fill). chooser.feedback nhan muc log (fact moi, chi phi thuc).
    Cung Gateway / execute / audit / log nhu run_policy."""
    rate = L.RATE_LIMIT if rate is None else rate
    roe = m["roe"]
    state._deny |= set(L.deny_ips_of(m))                  # cung danh sach loai tru voi Gateway (gateway = may host)
    gw = Gateway(roe["allow_domains"], roe["allow_cidrs"], deny_ips=L.deny_ips_of(m), budget={"requests": budget},
                 killfile=os.path.join(lab.build, "KILL"), passive_sources=roe["passive_sources"],
                 rate_limit=L.RATE_LIMIT)
    log, stop, skipped = [], None, set()
    t_dec = time.monotonic()

    def _audit(e):
        if audit is not None:
            audit.append(json.loads(json.dumps({k: v for k, v in e.items() if k not in (
                "obs", "measure", "gaps", "state_digest", "pages_digest", "env", "rate")}, default=list)))
    while True:
        avail = [(a, t) for a in chooser.actions() for t in L.targets(state, a) if (a, t) not in skipped]
        if not avail:
            break
        pick = chooser.pick(state, avail)
        if pick is None:
            stop = "policy_stop"
            break
        a, t = pick
        g = guard() if guard else None
        if g:
            stop = g
            log.append({"i": len(log), "action": a, "num": L.NUM[a], "target": t, "decision": g,
                        "spent_before": gw.spent["requests"]})
            _audit(log[-1])
            break
        p = dict(L.params(state, a, t), rate=rate)
        act = Action(name=a, adapter="lib", target=scope_target(a, t, m), params=p)
        d = gw.authorize(act)
        if not d.allow:
            log.append({"i": len(log), "action": a, "num": L.NUM[a], "target": t, "decision": d.reason,
                        "c_max": L.c_max(p), "spent_before": gw.spent["requests"]})
            _audit(log[-1])
            if chooser.prefix:
                stop = d.reason
                break
            skipped.add((a, t))
            chooser.refused(a, t)
            continue
        decide_s = round(time.monotonic() - t_dec, 4)
        entry = execute(lab, state, a, t, p, gw, len(log))
        entry.setdefault("timing", {})["decide_s"] = decide_s
        t_dec = time.monotonic()
        log.append(entry)
        _audit(entry)
        chooser.feedback(a, t, entry)
        _log_row(log_path, entry)
    return log, gw.spent["requests"], stop


def timing_summary(log, wall_s=None):
    """Hach toan thoi gian + toc do hieu dung cua MOT run (P8).
    issue_s: thoi gian phat request (worker/Nuclei); decide_s: chinh sach + Gateway; measure_s: do dem; apply_s: cap nhat
    trang thai. toc do hieu dung = tong don vi / tong issue_s (va / wall-clock). Khoang cach: gop bieu do moi action."""
    ex = [e for e in log if e.get("decision") == "ok"]
    tot = {k: round(sum((e.get("timing") or {}).get(k) or 0 for e in ex), 3)
           for k in ("issue_s", "decide_s", "measure_s", "apply_s", "env_retry_s")}
    units = sum(e.get("target_units") or 0 for e in ex)
    hist = [0] * (len(RC.GAP_EDGES) + 1)
    n_ts, mins = 0, []
    for e in ex:
        g = e.get("gaps") or {}
        for i, c in enumerate(g.get("hist") or []):
            hist[i] += c
        n_ts += g.get("n") or 0
        if g.get("min_gap_s") is not None:
            mins.append(g["min_gap_s"])
    return {"wall_s": wall_s, **tot, "units": units, "n_actions": len(ex),
            "effective_rate_issue": round(units / tot["issue_s"], 3) if tot["issue_s"] else None,
            "effective_rate_wall": round(units / wall_s, 3) if wall_s else None,
            "gaps": {"edges_s": list(RC.GAP_EDGES), "hist": hist, "n_requests_net": n_ts,
                     "min_s": min(mins) if mins else None, "p50_le_s": RC.hist_quantile(hist, 0.5),
                     "p90_le_s": RC.hist_quantile(hist, 0.9), "p99_le_s": RC.hist_quantile(hist, 0.99)}}


def state_digest(state):
    """Dau van trang thai sau action (chan doan tien to): cands theo origin + so fact."""
    h = hashlib.sha256()
    for k in sorted(state.cands):
        h.update(json.dumps([k, sorted(state.cands[k])]).encode())
    return {"cands": h.hexdigest()[:16], "n_cands": sum(len(v) for v in state.cands.values()),
            "n_facts": len(state.facts)}


def pages_digest(out):
    """Ket qua crawl -> [path, status, length, sha8] moi trang (phat hien phan hoi khac giua cac lan chay)."""
    r = (out or {}).get("result")
    if not isinstance(r, dict) or "pages" not in r:
        return None
    return [[pg["path"], pg["resp"].get("status"), pg["resp"].get("length"), (pg["resp"].get("body_sha256") or "")[:8]]
            for pg in r["pages"]]


def _resp_obs(r):
    r = r or {}
    return [r.get("status"), r.get("length"), (r.get("body_sha256") or "")[:16], bool(r.get("short"))]


def observations(kind, out):
    """Quan sat THEO TUNG REQUEST cua mot lan chay action: [[khoa request, gia tri quan sat], ...] theo thu tu gui.
    Dung cho test tien to co dieu kien (lech phai co bang chung phia muc tieu). nuclei: tap finding (sap xep)."""
    res = (out or {}).get("result")
    obs = []
    if kind == "http":
        for r in res or []:
            obs.append([["http", r.get("host") or "", r.get("path"), r.get("rid")], _resp_obs(r.get("resp"))])
    elif kind in ("crawl", "dirlist"):
        for pg in (res or {}).get("pages", []):
            obs.append([["http", pg["path"]], _resp_obs(pg.get("resp"))])
    elif kind == "js":
        for f in res or []:
            obs.append([["http", f.get("path")], _resp_obs(f.get("resp")) + [sorted(f.get("paths") or [])]])
    elif kind == "dns":
        for r in res or []:
            obs.append([["dns", r.get("name")], [r.get("rcode"), sorted(r.get("a") or []), r.get("wc_http")]])
    elif kind == "ports":
        for r in res or []:
            obs.append([["port", r.get("ip"), r.get("port")], [r.get("state")]])
    elif kind == "tls":
        for r in res or []:
            obs.append([["tls", r.get("ip"), r.get("port")], [sorted(r.get("sans") or []), r.get("error")]])
    elif kind == "passive":
        obs.append([["passive"], _resp_obs(res)])
    elif kind == "nuclei":
        obs = sorted([[["finding", f.get("template"), f.get("matcher"), f.get("matched")], _resp_obs(f.get("resp"))]
                      for f in res or []], key=lambda x: json.dumps(x[0]))
    return obs


def _attempt(lab, state, a, t, p, i, k):
    pl = L.plan(state, a, t, p, {"passive": lab.passive})
    pl.spec["rate"] = p.get("rate", L.RATE_LIMIT)       # worker/Nuclei cuong che (Gateway da kiem <= ROE)
    lab.mark()
    t0 = time.monotonic()
    if pl.kind == "worker":
        pl.spec["origin_rates"] = dict(getattr(state, "origin_rates", {}) or {})    # TASK 28: AIMD giu qua action
        out = lab.worker(pl.spec, f"a{i}" + (f"r{k}" if k else ""))
        _keep_rates(state, pl.spec, out)
    else:
        orate = (getattr(state, "origin_rates", {}) or {}).get(pl.spec.get("url"))
        if orate is not None:                            # Nuclei theo toc do hien thoi cua origin (khong vuot R)
            pl.spec["rate"] = min(pl.spec["rate"], orate)
        out = lab.nuclei(pl.spec, state, f"a{i}" + (f"r{k}" if k else ""))
    wall = round(time.monotonic() - t0, 3)
    t1 = time.monotonic()
    meas = lab.measure(L.GROUP[a] if a not in L.PASSIVE else "passive")
    meas.setdefault("measure_s", round(time.monotonic() - t1, 3))       # do dem (barrier sniffer), KHONG phat request
    return pl, out, wall, meas


def _keep_rates(state, spec, out):
    """Worker tra toc do AIMD cac origin (chi muc < R) -> state.origin_rates (origin co trong spec ma vang -> da hoi R)."""
    if not hasattr(state, "origin_rates"):
        return
    got = (out or {}).get("origin_rates")
    if got is None:
        return
    for k in list(spec.get("origin_rates") or {}):
        if k not in got:
            state.origin_rates.pop(k, None)
    state.origin_rates.update({k: float(v) for k, v in got.items()})


def run_prefix_step(lab, pl, out, a, i, meas, state=None):
    """Buoc van tay theo tien to (L.PREFIX_ACTIONS) sau lo chinh: gui duong dan ngau nhien duoi tien to ung vien, cong
    don vi do duoc vao `meas` (chi phi cua chinh action, <= L.PREFIX_COST, da nam trong c_max)."""
    if not pl.followup:
        return None
    spec, finish = pl.followup(out["result"])
    if not spec:
        return None
    spec["rate"] = pl.spec.get("rate", L.RATE_LIMIT)
    spec["origin_rates"] = dict(getattr(state, "origin_rates", {}) or {})
    lab.mark()
    out2 = lab.worker(spec, f"a{i}p")
    _keep_rates(state, spec, out2)
    m2 = lab.measure(L.GROUP[a])
    for key in ("units", "http_proxy", "http_direct"):
        meas[key] = (meas.get(key) or 0) + (m2.get(key) or 0)
    meas["rate_max_1s"] = max(meas.get("rate_max_1s") or 0, m2.get("rate_max_1s") or 0)
    res = finish(out2["result"])
    return {"requests": len(spec["requests"]), "units": m2.get("units"), "prefixes": res,
            "obs": observations("http", out2)}


def execute(lab, state, a, t, p, gw, i):
    """Cong suc khoe: muc tieu sap/khoi dong lai TRONG action -> env_fault: bo ket qua lan do, cho hoi phuc, chay
    lai (<= MAX_ENV_RETRY). Chi phi cac lan loi ghi RIENG (env_retry_cost), khong tinh vao chi phi chinh sach."""
    state.step = i
    before = set(state.facts)
    names = lab.related(a, t) if hasattr(lab, "related") else set()
    env = {"pre_wait_s": None, "attempts": [], "unrecovered": False}
    if names:
        st0 = lab.env_state()
        if any(st0.get(n, ("missing",))[0] != "running" for n in names):
            env["pre_wait_s"] = lab.wait_recovered(names)
    for k in range(MAX_ENV_RETRY + 1):
        pre = lab.env_state() if names else {}
        pl, out, wall, meas = _attempt(lab, state, a, t, p, i, k)
        post = lab.env_state() if names else {}
        changed = sorted(n for n in names if pre.get(n) != post.get(n))
        if not changed and not out.get("target_down"):
            break
        env["attempts"].append({"units": meas["units"], "wall_s": wall, "changed": changed,
                                "target_down": out.get("target_down"),
                                "restarts": {n: post.get(n, (None, None))[1] for n in changed}})
        if k == MAX_ENV_RETRY:
            env["unrecovered"] = True                     # giu ket qua lan cuoi, danh dau loi moi truong
            break
        env["attempts"][-1]["recover_s"] = lab.wait_recovered(names) if names else None
    t_ap = time.monotonic()
    state.observed = set()                                # 13b: tap fact quan sat duoc cua lan goi (chi log)
    try:
        pl.apply(out["result"])
        observed = sorted(state.observed or ())
    finally:
        state.observed = None
    apply_s = round(time.monotonic() - t_ap, 4)
    prefix = run_prefix_step(lab, pl, out, a, i, meas, state)
    state.done.add((a, t))                                # sau apply: js_pending do apply dat duoc GIU (chunk moi)
    actual = 1 if a in L.PASSIVE else meas["units"]       # thu dong: 1 request toi nguon thu dong (0 phia muc tieu)
    gw.charge({"requests": actual})
    new = sorted(set(state.facts) - before)
    return {"i": i, "action": a, "num": L.NUM[a], "target": t, "decision": "ok", "c_max": L.c_max(p),
            "client_sent": out.get("sent"), "actual": actual, "target_units": meas["units"], "measure": meas,
            "cap_hit": out.get("cap_hit"), "target_down": out.get("target_down"), "wall_s": wall,
            "timing": {"issue_s": wall, "measure_s": meas.get("measure_s"), "apply_s": apply_s,
                       "env_retry_s": round(sum(x["wall_s"] for x in env["attempts"]), 3)},
            "gaps": meas.get("gaps"),
            "rate": {"limit": pl.spec.get("rate"), "client_max_1s": (out.get("rate") or {}).get("max_1s"),
                     "net_max_1s": meas.get("rate_max_1s"), "client_hist": (out.get("rate") or {}).get("hist"),
                     "threshold": L.rate_threshold(a, pl.spec.get("rate"))},
            "new_facts": [list(k) for k in new],
            "observed_facts": [list(k) for k in observed],
            "env_fault": bool(env["attempts"]), "env_retry_cost": sum(x["units"] for x in env["attempts"]),
            "state_digest": state_digest(state), "pages_digest": pages_digest(out),
            "obs": observations(pl.spec.get("kind") if pl.kind == "worker" else "nuclei", out),
            "env": env if (env["attempts"] or env["pre_wait_s"] is not None) else None,
            "prefix": prefix,
            "spent_after": gw.spent["requests"]}
