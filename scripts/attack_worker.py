"""Worker action nguyen tu (chay TRONG container attacker v2_attacker, python:3.12-alpine, chi stdlib).

    python attack_worker.py spec.json result.json

Moi lan goi = MOT action nguyen tu. spec: {"kind": dns|ports|tls|http|crawl|js|passive, "cap": c_max, ...}
Worker dem don vi gui ra (1 HTTP request = 1 truy van DNS = 1 probe cong = 1 bat tay TLS = 1 don vi; KHONG retry)
va KHONG BAO GIO gui qua 'cap' -> chi phi thuc <= c_max ngay tu phia client. HTTP KHONG theo redirect.
"""
import json, os, posixpath, random, re, socket, ssl, struct, sys, tempfile, time
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labhttp import BODY_CAP, DOC_CAP, fetch  # noqa: E402

UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
STATIC_EXT = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map",
              ".webp", ".avif", ".bmp", ".mp4", ".mp3", ".pdf")


class Cap(Exception):
    pass


DOWN_AFTER = 20      # so loi KET NOI lien tiep (khong co phan hoi HTTP) -> coi target da chet, dung action som


class TargetDown(Cap):
    """Ngat mach: target khong phan hoi lien tiep (vd app crash) -> tra ket qua tung phan nhu khi cham tran."""


# TASK 28 (+ bo sung): toc do THEO ORIGIN kieu AIMD khi muc tieu tra 429 (= reconf.lib.library, test dong nhat)
AIMD_DECREASE, AIMD_MIN_RATE, AIMD_RECOVER_N, AIMD_INCREASE = 0.5, 1.0, 20, 1.25
RETRY_AFTER_CAP_S, RETRY_429 = 60.0, 1


def retry_after_s(v, now=None):
    """Header Retry-After (giay hoac HTTP-date) -> so giay cho, trong [0, RETRY_AFTER_CAP_S]; khong doc duoc -> None."""
    if v is None:
        return None
    v = str(v).strip()
    try:
        s = float(v)
    except ValueError:
        try:
            from email.utils import parsedate_to_datetime
            s = parsedate_to_datetime(v).timestamp() - (now if now is not None else time.time())
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
    return max(0.0, min(RETRY_AFTER_CAP_S, s))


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
        self.orate = {}             # origin -> toc do hien thoi (< rate) sau 429; vang = rate (khong nhip rieng)
        self.onext = {}
        self.okrun = {}
        self.n429 = 0

    def outcome(self, ok):
        self.fail_run = 0 if ok else self.fail_run + 1
        if self.fail_run >= DOWN_AFTER:
            self.down = True
            raise TargetDown()

    def take(self, origin=None):
        if self.sent >= self.cap:
            raise Cap()
        if self.rate:
            now = self.clock()
            if self.next_at is not None and now < self.next_at:
                self.sleep(self.next_at - now)
                now = self.clock()
            self.next_at = max(now, self.next_at or now) + 1.0 / self.rate
        r = self.orate.get(origin) if origin is not None else None
        if r is not None and (not self.rate or r < self.rate):     # chi origin da bi 429: nhip rieng cham hon
            now = self.clock()
            nx = self.onext.get(origin)
            if nx is not None and now < nx:
                self.sleep(nx - now)
                now = self.clock()
            self.onext[origin] = max(now, nx or now) + 1.0 / r
        self.sent += 1
        self.stamps.append(self.clock())

    def on_status(self, origin, resp):
        """AIMD theo origin. -> True neu la 429 (da giam toc + cho Retry-After): nguoi goi thu lai dung 1 lan."""
        if resp.get("status") == 429:
            self.n429 += 1
            base = self.rate or 40.0
            self.orate[origin] = max(AIMD_MIN_RATE, self.orate.get(origin, base) * AIMD_DECREASE)
            self.okrun[origin] = 0
            w = retry_after_s((resp.get("headers") or {}).get("retry-after"))
            if w:
                self.sleep(w)
                self.onext[origin] = self.clock()
            return True
        if resp.get("status") is not None and origin in self.orate:
            self.okrun[origin] = self.okrun.get(origin, 0) + 1
            if self.okrun[origin] >= AIMD_RECOVER_N:
                self.okrun[origin] = 0
                nr = self.orate[origin] * AIMD_INCREASE
                if self.rate and nr >= self.rate:
                    del self.orate[origin]                      # hoi ve R: bo nhip rieng
                    self.onext.pop(origin, None)
                else:
                    self.orate[origin] = nr
        return False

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
    return resp.get("status"), norm(resp.get("location")), norm((resp.get("body_head") or "")[:BODY_CAP])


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


def do_sweep(spec, meter):
    """Vong 2 (ip_sweep): TCP connect tung IP trong dai ROE; IP KHONG phan hoi o cong dau (het gio / khong toi duoc)
    -> bo cac cong con lai cua IP do (kham pha host kieu TCP ping); co phan hoi (mo / RST) -> thu het danh sach cong."""
    out = []
    for ip in spec["ips"]:
        for i, port in enumerate(spec["ports"]):
            r = do_ports({"targets": [[ip, port]], "timeout": spec.get("timeout", 1.0)}, meter)[0]
            out.append(r)
            if i == 0 and r["state"] == "filtered":
                break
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
SHORT_RETRIES = 2           # = reconf.lib.library.SHORT_RETRIES (test dong nhat)


def origin_key(r):
    return f"{r['scheme']}://{(r.get('host') or r['connect']).lower()}:{int(r['port'])}"


def _get(meter, r, head=BODY_CAP):
    okey = origin_key(r)
    meter.take(okey)
    path = r["path"].rstrip("\r\n")         # khong bao gio gui \r/\n cuoi dong (wordlist CRLF lot vao)
    res = fetch(r["scheme"], r["connect"], int(r["port"]), path, r.get("host"), headers={"User-Agent": UA},
                head=head)
    meter.outcome(res.get("status") is not None)
    if meter.on_status(okey, res):            # 429: da giam toc / cho Retry-After -> thu lai DUNG RETRY_429 lan
        for _ in range(RETRY_429):
            meter.take(okey)
            res2 = fetch(r["scheme"], r["connect"], int(r["port"]), path, r.get("host"), headers={"User-Agent": UA},
                         head=head)
            meter.on_status(okey, res2)
            res2["retried_429"] = True
            res = res2
    # than NGAN hon Content-Length da khai (muc tieu/proxy cat giua chung, so byte nhan duoc thay doi theo lan): hoi lai
    # DUNG SHORT_RETRIES lan (chi phi co dinh, <= meter.short_left phan hoi ngan / lan goi) va giu than DAI NHAT
    if res.get("short") and getattr(meter, "short_left", 0) > 0:
        meter.short_left -= 1
        for _ in range(SHORT_RETRIES):
            meter.take(okey)
            r2 = fetch(r["scheme"], r["connect"], int(r["port"]), path, r.get("host"), headers={"User-Agent": UA},
                       head=head)
            meter.on_status(okey, r2)                 # AIMD tinh ca lan doc lai (khong thu lai them)
            if r2.get("status") == res.get("status") and (r2.get("length") or 0) > (res.get("length") or 0):
                res = r2
        res["short_retried"] = SHORT_RETRIES
    return res


def do_http(spec, meter):
    out = []
    try:
        for r in spec["requests"]:
            out.append({"rid": r.get("rid"), "path": r["path"], "host": r.get("host"),
                        "resp": _get(meter, r, r.get("head") or spec.get("head", BODY_CAP))})   # head theo request (TASK 25)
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


JSON_LINK_KEYS = ("href", "link", "links", "_links", "routes", "url", "uri", "path", "self", "next", "prev")
_JSON_KV = re.compile(r'"(?:href|link|url|uri|path|self|next|prev)"\s*:\s*"([^"\\]{1,300})"')


def json_links(body):
    """Duong dan trong than JSON: gia tri chuoi cua khoa href/link/_links/routes/url/path... (de quy; HAL _links),
    chuoi trong mang 'routes'/'links'; than bi cat (khong parse duoc) -> regex cap khoa:gia tri. Thu tu tat dinh."""
    txt = (body or "").strip()
    if not txt or txt[0] not in "{[":
        return []
    out = []

    def add(v):
        if isinstance(v, str) and (v.startswith("/") or v.startswith(("http://", "https://"))) and v not in out:
            out.append(v)

    def walk(x, key=None):
        if isinstance(x, dict):
            for k2 in x:                                  # thu tu khoa cua tai lieu (json giu thu tu)
                v = x[k2]
                if k2 in JSON_LINK_KEYS:
                    if isinstance(v, str):
                        add(v)
                    elif isinstance(v, list):
                        for y in v:
                            add(y) if isinstance(y, str) else walk(y, k2)
                        continue
                if k2 == "routes" and isinstance(v, dict):    # {"/api/x": {...}} (vd WordPress REST index)
                    for rk in v:
                        add(rk)
                walk(v, k2)
        elif isinstance(x, list):
            for y in x:
                walk(y, key)
    try:
        walk(json.loads(txt))
    except ValueError:
        for m in _JSON_KV.findall(txt):
            add(m)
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
                                "host": o["host"]}, head=BODY_CAP)
            pages.append({"path": path, "depth": d, "resp": resp})
            if d >= spec["max_depth"] or resp.get("status") != 200:
                continue
            for u in links_of(resp.get("body_head"), base + path) + \
                    [urljoin(base + path, j) for j in json_links(resp.get("body_head"))]:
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


# ---- trich duong dan tu JS (vong 2, TASK 22; ky thuat chung nhu LinkFinder/jsluice - KHONG chuoi dac thu ung dung)
# (1) chuoi "/x" sau dau nhay HOAC sau '}' cua template literal (`${host}/rest/x`); ket thuc o nhay / '?' / '${'
_JS_PATH = re.compile(r'''(?:["'`]|\})(/[A-Za-z0-9_\-./]{2,120})(?=["'`?]|\$\{)''')
# (2) tien to: bien/thuoc tinh co ten kieu base/prefix/api/host/root/url/endpoint gan chuoi bat dau '/'
#     (co the sau "<bieu thuc>+"); doan: chuoi "/x" ngay sau "<dinh danh>+" hoac "${<dinh danh>}"
_BASE_NAME = re.compile(r"(prefix|base|api|host|root|url|endpoint)", re.I)
_BASE_ASSIGN = re.compile(r'''([A-Za-z_$][\w$]*)\s*[=:]\s*(?:[\w$.]{1,60}\s*\+\s*)?["'`]((?:\\?/)[A-Za-z0-9_\-.\\/]{1,80})["'`]''')
_FRAG_PLUS = re.compile(r'''([\w$.]{1,60})\s*\+\s*["'`](/[A-Za-z0-9_\-./]{1,120})["'`?]''')
_FRAG_TPL = re.compile(r"\$\{([\w$.]{1,60})\}(/[A-Za-z0-9_\-./]{1,120})(?=[\"'`?]|\$\{)")
# (5) route tham so: `${base}/${id}[/duoi]` hoac base+"/"+id
_PARAM_TPL = re.compile(r"\$\{([\w$.]{1,60})\}/\$\{[\w$.]{1,60}\}((?:/[A-Za-z0-9_\-]+)*)(?=[\"'`?])")
_PARAM_PLUS = re.compile(r'''([\w$.]{1,60})\s*\+\s*["'`]/["'`]\s*\+\s*[\w$.]{1,60}''')
# (3) duong dan tuong doi khong '/' dau, duoi .json/.yaml/.yml
_REL_DOC = re.compile(r'''["'`]((?:\./)?[A-Za-z0-9_\-][A-Za-z0-9_\-./]{0,118}\.(?:json|ya?ml))["'`]''')
# (4) chunk JS import tuong doi (webpack/vite): "./x.js" / "../x.mjs"
_REL_JS = re.compile(r'''["'`](\.{1,2}/[A-Za-z0-9_\-./]{1,160}\.m?js)["'`]''')
JS_COMBO_MAX = 200          # to hop tien to + doan / file (ung vien; chi phi kiem nam o crawl - c_max cua crawl)
JS_PARAM_MAX = 50           # mau tham so / file (1 the hien / mau)


def _ok_path(m):
    return not m.startswith("//") and not m.lower().endswith(STATIC_EXT + (".js", ".mjs"))


def _last(ident):
    return ident.rsplit(".", 1)[-1]


def js_extract(body, file_path="/"):
    """Than JS -> {"paths": [...], "params": [(goc, duoi)], "js": [chunk tuyet doi]}. Thuan, tat dinh."""
    body = body or ""
    paths = {m for m in _JS_PATH.findall(body) if _ok_path(m)}
    bases = {}                                              # ten -> [(vi tri, tien to)]
    for mo in _BASE_ASSIGN.finditer(body):
        name, lit = mo.group(1), mo.group(2).replace("\\/", "/").rstrip("/")
        if _BASE_NAME.search(name) and lit.startswith("/") and len(lit) > 1 and "//" not in lit:
            bases.setdefault(name, []).append((mo.start(), lit))

    def base_of(ident, pos):
        cands = bases.get(_last(ident)) or []
        before = [b for p, b in cands if p < pos]
        return before[-1] if before else (cands[0][1] if cands else None)
    combos = []
    for rx in (_FRAG_PLUS, _FRAG_TPL):
        for mo in rx.finditer(body):
            b = base_of(mo.group(1), mo.start())
            if b and _ok_path(mo.group(2)) and not mo.group(2).startswith(b + "/"):
                combos.append(b + mo.group(2))
    paths |= set(sorted(set(combos))[:JS_COMBO_MAX])
    params = set()
    for mo in _PARAM_TPL.finditer(body):
        b = base_of(mo.group(1), mo.start())
        if b:
            params.add((b, mo.group(2) or ""))
    for mo in _PARAM_PLUS.finditer(body):
        b = base_of(mo.group(1), mo.start())
        if b:
            params.add((b, ""))
    for m in _REL_DOC.findall(body):
        if "://" not in m and "//" not in m:
            paths.add("/" + m.lstrip("./"))
    d = posixpath.dirname(file_path.split("?")[0]) or "/"
    chunks = sorted({posixpath.normpath(posixpath.join(d, m)) for m in _REL_JS.findall(body)})
    return {"paths": sorted(paths), "params": sorted(params)[:JS_PARAM_MAX], "js": chunks}


def do_js(spec, meter):
    o = spec["origin"]
    out = []
    try:
        for path in spec["files"]:
            resp = _get(meter, {"scheme": o["scheme"], "connect": o["connect"], "port": o["port"], "path": path,
                                "host": o["host"]}, head=DOC_CAP)
            ex = js_extract(resp.get("body_head"), path)        # nhu vong 1: moi than nhan duoc
            resp.pop("body_head", None)
            out.append({"path": path, "resp": resp, "paths": ex["paths"], "params": ex["params"], "js": ex["js"]})
    except Cap:
        pass
    return out


LISTING_MARKERS = ("Index of /", "<title>listing directory", 'id="files"')     # = reconf.classify (test dong nhat)
_HREF = re.compile(r'href="([^"#?]+)"', re.I)


def is_listing(resp):
    body = resp.get("body_head") or ""
    return resp.get("status") == 200 and any(m in body for m in LISTING_MARKERS)


def listing_entries(body, dir_path):
    base = dir_path if dir_path.endswith("/") else dir_path + "/"
    out = []
    for h in _HREF.findall(body or ""):
        if h.startswith(("http://", "https://", "//", "mailto:")):
            continue
        full = urlsplit(urljoin("http://x" + dir_path, h)).path
        if not full.startswith(base) or full == base:
            continue
        rest = full[len(base):]
        if not rest or rest.startswith("..") or "/" in rest.rstrip("/"):
            continue
        if full not in out:
            out.append(full)
    return out


def do_dirlist(spec, meter):
    """GET moi muc cua thu muc liet ke da biet (cap 1, <= max_entries / thu muc); muc la trang liet ke -> thu muc con,
    GET cac muc cua no (cap 2) cho toi max_subdirs thu muc con. BFS, thu tu tat dinh (thu tu muc trong trang)."""
    o = spec["origin"]
    seen, pages, subdirs = set(), [], []
    queue = [(e, 1) for d in spec["dirs"] for e in d["entries"][:spec["max_entries"]]]
    try:
        while queue:
            path, lvl = queue.pop(0)
            if path in seen:
                continue
            seen.add(path)
            resp = _get(meter, {"scheme": o["scheme"], "connect": o["connect"], "port": o["port"], "path": path,
                                "host": o["host"]}, head=BODY_CAP)
            pages.append({"path": path, "level": lvl, "resp": resp})
            if lvl < spec["max_depth"] and is_listing(resp) and len(subdirs) < spec["max_subdirs"]:
                subdirs.append(path)
                queue += [(e, lvl + 1) for e in listing_entries(resp.get("body_head"), path)[:spec["max_entries"]]]
    except Cap:
        pass
    return {"pages": pages, "subdirs": subdirs}


def do_passive(spec, meter):
    meter.take()
    r = fetch(spec["scheme"], spec["connect"], int(spec["port"]), spec["path"], spec["host"],
              headers={"User-Agent": UA}, head=DOC_CAP)
    return r


KINDS = {"dns": do_dns, "ports": do_ports, "sweep": do_sweep, "tls": do_tls, "http": do_http, "crawl": do_crawl, "js": do_js,
         "passive": do_passive, "dirlist": do_dirlist}


def main():
    spec = json.load(open(sys.argv[1], encoding="utf-8"))
    meter = Meter(spec["cap"], spec.get("rate"))
    meter.short_left = int(spec.get("short_max", 0))
    meter.orate = {k: float(v) for k, v in (spec.get("origin_rates") or {}).items()}
    t0 = time.monotonic()
    cap_hit = False
    try:
        res = KINDS[spec["kind"]](spec, meter)
    except Cap:
        res, cap_hit = None, True
    json.dump({"result": res, "sent": meter.sent, "cap": meter.cap, "target_down": meter.down,
               "cap_hit": cap_hit or meter.sent >= meter.cap, "rate": meter.rate_stats(),
               "origin_rates": meter.orate, "n429": meter.n429,
               "seconds": round(time.monotonic() - t0, 3)}, open(sys.argv[2], "w", encoding="utf-8"))


if __name__ == "__main__":
    main()
