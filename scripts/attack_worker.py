"""Worker action nguyen tu (chay TRONG container attacker v2_attacker, python:3.12-alpine, chi stdlib).

    python attack_worker.py spec.json result.json

Moi lan goi = MOT action nguyen tu. spec: {"kind": dns|ports|tls|http|crawl|js|passive, "cap": c_max, ...}
Worker dem don vi gui ra (1 HTTP request = 1 truy van DNS = 1 probe cong = 1 bat tay TLS = 1 don vi; KHONG retry)
va KHONG BAO GIO gui qua 'cap' -> chi phi thuc <= c_max ngay tu phia client. HTTP KHONG theo redirect.
"""
import json, os, random, re, socket, ssl, struct, sys, tempfile, time
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labhttp import fetch  # noqa: E402

UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
STATIC_EXT = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map",
              ".webp", ".avif", ".bmp", ".mp4", ".mp3", ".pdf")


class Cap(Exception):
    pass


DOWN_AFTER = 20      # so loi KET NOI lien tiep (khong co phan hoi HTTP) -> coi target da chet, dung action som


class TargetDown(Cap):
    """Ngat mach: target khong phan hoi lien tiep (vd app crash) -> tra ket qua tung phan nhu khi cham tran."""


class Meter:
    """Dem don vi gui + tran c_max + TRAN TOC DO ROE (token bucket dung luong 1, nap `rate` token/s):
    moi don vi cho toi luot -> trong MOI cua so 1 s co <= rate+1 don vi. Ghi dau thoi gian de bao toc do thuc."""

    def __init__(self, cap, rate=None, clock=time.monotonic, sleep=time.sleep):
        self.cap = int(cap)
        self.sent = 0
        self.fail_run = 0
        self.down = False
        self.rate = float(rate) if rate else None
        self.clock, self.sleep = clock, sleep
        self.next_at = None
        self.stamps = []

    def outcome(self, ok):
        self.fail_run = 0 if ok else self.fail_run + 1
        if self.fail_run >= DOWN_AFTER:
            self.down = True
            raise TargetDown()

    def take(self):
        if self.sent >= self.cap:
            raise Cap()
        if self.rate:
            now = self.clock()
            if self.next_at is not None and now < self.next_at:
                self.sleep(self.next_at - now)
                now = self.clock()
            self.next_at = max(now, self.next_at or now) + 1.0 / self.rate
        self.sent += 1
        self.stamps.append(self.clock())

    def rate_stats(self):
        """So don vi lon nhat trong MOI cua so 1 s (phia client) + phan bo so don vi theo tung giay."""
        ts, best, j = self.stamps, 0, 0
        for i, t in enumerate(ts):
            while ts[j] <= t - 1.0:
                j += 1
            best = max(best, i - j + 1)
        per = {}
        for t in ts:
            k = int(t - ts[0])
            per[k] = per.get(k, 0) + 1
        return {"limit": self.rate, "max_1s": best, "seconds": len(per),
                "hist": {str(c): sum(1 for v in per.values() if v == c) for c in sorted(set(per.values()))}}


# ---------------------------------------------------------------- DNS (UDP, 1 goi = 1 truy van, khong retry)
def _qname(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"


def _read_name(buf, off):
    labels, jumped, end = [], False, None
    for _ in range(64):
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            off, jumped = ptr, True
            continue
        labels.append(buf[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels).lower(), (end if jumped else off)


def dns_query(server, name, qtype=1, timeout=2.0):
    tid = random.randint(0, 0xFFFF)
    pkt = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + _qname(name) + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (server, 53))
        buf, _ = s.recvfrom(4096)
    except OSError as e:
        return {"name": name, "rcode": None, "error": type(e).__name__}
    finally:
        s.close()
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", buf[:12])
    off = 12
    for _ in range(qd):
        _, off = _read_name(buf, off)
        off += 4
    a, cname, ns = [], [], []
    for _ in range(an):
        _, off = _read_name(buf, off)
        rtype, _, _, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        rd = buf[off:off + rdlen]
        if rtype == 1 and rdlen == 4:
            a.append(socket.inet_ntoa(rd))
        elif rtype == 5:
            cname.append(_read_name(buf, off)[0])
        elif rtype == 2:
            ns.append(_read_name(buf, off)[0])
        off += rdlen
    return {"name": name, "rcode": flags & 0xF, "a": a, "cname": cname, "ns": ns}


# chu ky phan hoi "khong co vhost" - BAN SAO cua reconf.lib.library.vhost_sig (test kiem hai ban trung nhau)
_DYN = re.compile(r"(?=[A-Za-z0-9+/]*(?:\d|[a-z][A-Za-z0-9+/]*[A-Z]|[A-Z][A-Za-z0-9+/]*[a-z]))[A-Za-z0-9+/]{16,}={0,2}|"
                  r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9A-Fa-f]{12,}|\d+")


def vsig(resp, name):
    def norm(x):
        return _DYN.sub("#", (x or "").replace(name, "{h}"))
    return resp.get("status"), norm(resp.get("location")), norm((resp.get("body_head") or "")[:4096])


def wildcard_http(spec, meter, out):
    """Loc wildcard kieu puredns: IP wildcard = hop cac IP cua nhan ngau nhien; phan hoi HTTP mac dinh = GET / voi
    Host ngau nhien (phai giong nhau giua cac nhan). Ten co IP trong tap wildcard -> GET / voi Host = ten:
    'same' (khong phai host rieng) | 'diff' | 'undecidable'. Chi dung thong tin attacker thay."""
    wc = spec["wildcard_http"]
    rnd = list(wc["randoms"])
    ans = {r["name"]: [i for i in (r.get("a") or [])] for r in out}
    wild_all = sorted({ip for n in rnd for ip in ans.get(n, [])})
    wild = wild_all[:int(wc["max_ips"])]
    defaults = {}
    for ip in wild:
        sigs = []
        for n in rnd:
            if ip in ans.get(n, []):
                meter.take()
                sigs.append(vsig(fetch(wc["scheme"], ip, int(wc["port"]), "/", n, headers={"User-Agent": UA}), n))
        ok = sigs and sigs[0][0] is not None and all(x == sigs[0] for x in sigs)
        defaults[ip] = sigs[0] if ok else None
    for r in out:
        if r["name"] in rnd or not r.get("a") or not set(r["a"]) <= set(wild_all):
            continue
        cand = sorted(set(r["a"]) & set(wild))
        d = defaults.get(cand[0]) if cand else None
        if d is None:
            r["wc_http"] = "undecidable"
            continue
        meter.take()
        got = vsig(fetch(wc["scheme"], cand[0], int(wc["port"]), "/", r["name"], headers={"User-Agent": UA}),
                   r["name"])
        r["wc_http"] = "same" if got == d else "diff"
    return out


def do_dns(spec, meter):
    out = []
    try:
        for q in spec["queries"]:
            meter.take()
            out.append(dns_query(spec["server"], q["name"], q.get("qtype", 1)))
        if spec.get("wildcard_http"):
            wildcard_http(spec, meter, out)
    except Cap:
        pass
    return out


# ---------------------------------------------------------------- cong (TCP connect, 1 lan, khong retry)
def do_ports(spec, meter):
    out = []
    for ip, port in spec["targets"]:
        meter.take()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(spec.get("timeout", 1.0))
        try:
            s.connect((ip, int(port)))
            st = "open"
        except ConnectionRefusedError:
            st = "closed"
        except OSError:
            st = "filtered"
        finally:
            s.close()
        out.append({"ip": ip, "port": int(port), "state": st})
    return out


# ---------------------------------------------------------------- TLS SAN (1 bat tay / host:port)
def do_tls(spec, meter):
    out = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for t in spec["targets"]:
        meter.take()
        rec = {"ip": t["ip"], "port": t["port"], "sni": t.get("sni")}
        try:
            with socket.create_connection((t["ip"], int(t["port"])), timeout=5) as s:
                with ctx.wrap_socket(s, server_hostname=t.get("sni")) as ts:
                    der = ts.getpeercert(binary_form=True)
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
                fh.write(ssl.DER_cert_to_PEM_cert(der))
                path = fh.name
            info = ssl._ssl._test_decode_cert(path)
            os.unlink(path)
            rec["sans"] = sorted({v for k, v in info.get("subjectAltName", ()) if k == "DNS"})
            rec["subject_cn"] = [v for rdn in info.get("subject", ()) for k, v in rdn if k == "commonName"]
            rec["issuer"] = [v for rdn in info.get("issuer", ()) for k, v in rdn if k in ("commonName", "organizationName")]
        except Exception as e:  # noqa: BLE001
            rec["error"] = f"{type(e).__name__}: {e}"[:200]
        out.append(rec)
    return out


# ---------------------------------------------------------------- HTTP
def _get(meter, r, head=65536):
    meter.take()
    res = fetch(r["scheme"], r["connect"], int(r["port"]), r["path"], r.get("host"), headers={"User-Agent": UA},
                head=head)
    meter.outcome(res.get("status") is not None)
    return res


def do_http(spec, meter):
    out = []
    try:
        for r in spec["requests"]:
            out.append({"rid": r.get("rid"), "path": r["path"], "host": r.get("host"),
                        "resp": _get(meter, r, spec.get("head", 65536))})
    except Cap:
        pass
    return out


_LINK = re.compile(r'''(?:href|src|action)\s*=\s*["']([^"'#\s<>]+)''', re.I)


def links_of(body, base_url):
    out = []
    for h in _LINK.findall(body or ""):
        if h.startswith(("javascript:", "mailto:", "data:", "tel:")):
            continue
        out.append(urljoin(base_url, h))
    return out


def do_crawl(spec, meter):
    """BFS cung origin, do sau <= max_depth, <= cap trang. Ghi lai link JS (cho js_link_extract) va link origin khac."""
    o = spec["origin"]
    base = f"{o['scheme']}://{o['host']}:{o['port']}"
    queue = [(p, 0) for p in spec["seeds"]]
    seen, pages, js, ext = set(), [], set(), set()
    try:
        while queue:
            path, d = queue.pop(0)
            if path in seen:
                continue
            seen.add(path)
            resp = _get(meter, {"scheme": o["scheme"], "connect": o["connect"], "port": o["port"], "path": path,
                                "host": o["host"]}, head=262144)
            pages.append({"path": path, "depth": d, "resp": resp})
            if d >= spec["max_depth"] or resp.get("status") != 200:
                continue
            for u in links_of(resp.get("body_head"), base + path):
                p = urlsplit(u)
                port = p.port or {"http": 80, "https": 443}.get(p.scheme)
                if (p.scheme, (p.hostname or "").lower(), port) != (o["scheme"], o["host"].lower(), int(o["port"])):
                    if p.scheme in ("http", "https"):
                        ext.add(u)
                    continue
                tgt = (p.path or "/") + ("?" + p.query if p.query else "")
                low = p.path.lower()
                if low.endswith((".js", ".mjs")):
                    js.add(tgt)
                    continue
                if low.endswith(STATIC_EXT):
                    continue
                if tgt not in seen:
                    queue.append((tgt, d + 1))
    except Cap:
        pass
    return {"pages": pages, "js": sorted(js), "ext": sorted(ext)}


_JS_PATH = re.compile(r'''["'`](/[A-Za-z0-9_\-./]{2,120})["'`?]''')


def do_js(spec, meter):
    o = spec["origin"]
    out = []
    try:
        for path in spec["files"]:
            resp = _get(meter, {"scheme": o["scheme"], "connect": o["connect"], "port": o["port"], "path": path,
                                "host": o["host"]}, head=8 * 1024 * 1024)
            paths = sorted({m for m in _JS_PATH.findall(resp.get("body_head") or "")
                            if not m.startswith("//") and not m.lower().endswith(STATIC_EXT + (".js", ".mjs"))})
            resp.pop("body_head", None)
            out.append({"path": path, "resp": resp, "paths": paths})
    except Cap:
        pass
    return out


def do_passive(spec, meter):
    meter.take()
    r = fetch(spec["scheme"], spec["connect"], int(spec["port"]), spec["path"], spec["host"],
              headers={"User-Agent": UA}, head=8 * 1024 * 1024)
    return r


KINDS = {"dns": do_dns, "ports": do_ports, "tls": do_tls, "http": do_http, "crawl": do_crawl, "js": do_js,
         "passive": do_passive}


def main():
    spec = json.load(open(sys.argv[1], encoding="utf-8"))
    meter = Meter(spec["cap"], spec.get("rate"))
    t0 = time.monotonic()
    cap_hit = False
    try:
        res = KINDS[spec["kind"]](spec, meter)
    except Cap:
        res, cap_hit = None, True
    json.dump({"result": res, "sent": meter.sent, "cap": meter.cap, "target_down": meter.down,
               "cap_hit": cap_hit or meter.sent >= meter.cap, "rate": meter.rate_stats(),
               "seconds": round(time.monotonic() - t0, 3)}, open(sys.argv[2], "w", encoding="utf-8"))


if __name__ == "__main__":
    main()
