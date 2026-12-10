"""Bo phan loai phan hoi HTTP DUNG CHUNG (Q1) - oracle GT (scripts/gt_oracle.py qua range/gen/v2/gt/adjudicate.py)
va bo cham/chuyen dau ra cong cu thanh fact (reconf.lib.facts) import CUNG ham classify() o day.

Nhan (KHONG theo redirect):
  exists   : 2xx / 401 / 403 / 405, hoac 3xx ve CHINH origin (cung scheme+host+port)
  absent   : 404
  soft404  : khop van tay soft-404 cua origin (tru '/'), bat ke status
  redirect : 3xx ra origin khac -> Location chi la UNG VIEN
  blocked  : trang chan CRS (Q2) hoac 429 (rate limit)
  relaxed_exists : 400 / 422 / 500 / 501 KHAC van tay soft-404 (Q3: route co ton tai nhung thieu tham so) -> detail
             http_<status>. Tang GT relaxed (oracle) va fact relaxed cua attacker (bo cham) dung CUNG nhan nay.
             Chinh sach KHONG thay nhan nay: policy_label() -> 'error' (trang thai policy giu nguyen nhu truoc).
  error    : khong co phan hoi, hoac status khac (502, 503, 3xx...) -> detail http_<status>

Van tay trang chan CRS (owasp/modsecurity-crs nginx): 403 + than la trang 403 MAC DINH cua nginx KHONG kem phien ban
(SERVER_TOKENS=off) + header CORS ma image gan cho moi 403 (more_set_headers -s 403, cors.conf.template).
403 cua chinh ung dung (than khac) di qua CRS -> van la exists.

Van tay soft-404 (moi origin, >= 2 duong dan ngau nhien):
  (1) chinh xac (cu): cung status + cung body_sha256 (khong 3xx) / cung Location sau khi thay token -> {nx};
  (2) HANH VI (>= BEHAVIOR_MIN = 3 duong dan ngau nhien, gom 1 duong dan nhieu doan): moi mau co CUNG chu ky ->
      moi phan hoi co chu ky do la soft404. Chu ky:
        3xx : (status, origin cua Location, duong dan Location voi duong dan da hoi -> {nx}, BO query) - bat "them /"
              ({nx}/), "ve /login" (/login?redirectTo=...), "ve /" (/);
        khac: (status, sha256 cua 'dang than' = than dau (HEAD_CMP ky tu) bo duong dan da hoi (tho / ma hoa URL /
              HTML), token, chuoi hex >= 8 / so -> 200/403 than "giong nhau" du trang lap lai duong dan hay nonce.
"""
import hashlib
import html
import re
from collections import namedtuple
from urllib.parse import quote, quote_plus, unquote, urljoin, urlsplit

LABELS = ("exists", "absent", "soft404", "redirect", "blocked", "relaxed_exists", "error")
Label = namedtuple("Label", "label detail")

EXISTS_STATUS = {401, 403, 405}
RELAXED_STATUS = {400, 422, 500, 501}      # Q3: gt_relaxed (route ton tai nhung thieu tham so)
DEFAULT_PORT = {"http": 80, "https": 443}
CRS_BODY = re.compile(r"<title>403 Forbidden</title>.*<center>nginx</center>", re.S | re.I)
CRS_HEADERS = {"access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS"}
LISTING_MARKERS = ("Index of /", "<title>listing directory", 'id="files"')
NX_TOKEN = "nx-"
BEHAVIOR_MIN = 3                # so duong dan ngau nhien toi thieu de lap van tay hanh vi
BODY_CAP = 256 * 1024           # tran chung moi quyet dinh dua tren than (= scripts/labhttp.BODY_CAP)
HEAD_CMP = BODY_CAP             # dang than so tren TOAN than toi tran (truoc: 4 KiB dau)
# van tay THEO TIEN TO thu muc (vd Grafana 401 cho moi /api/*): tien to co >= PREFIX_K phan hoi exists CUNG chu ky hanh vi
# -> gui PREFIX_PROBES duong dan ngau nhien duoi tien to; ca PREFIX_PROBES cung chu ky do -> moi phan hoi khop chu ky
# duoi tien to "khong phan biet duoc voi khong ton tai". Toi da PREFIX_MAX tien to / lo (chi phi cong vao c_max).
PREFIX_K = 5
PREFIX_MAX = 4
PREFIX_PROBES = BEHAVIOR_MIN
# anh em theo CHUOI (catch-all kieu Grafana '/api*', Juice '/api/users*'): goc chuoi S (tien to theo doan, KHONG '/'
# cuoi) co >= SIBLING_K phan hoi exists cung chu ky tren duong dan bat dau bang S -> SIBLING_PROBES duong dan
# "S<ngau nhien>" (khong '/' ngan cach); ca SIBLING_PROBES cung chu ky -> moi phan hoi khop chu ky bat dau bang S la
# khong phan biet duoc. Toi da SIBLING_MAX goc chuoi / lo.
SIBLING_K = PREFIX_K
SIBLING_MAX = 4
SIBLING_PROBES = BEHAVIOR_MIN
# dang co '/' cuoi: khi CA BEHAVIOR_MIN mau ngau nhien dang khong '/' deu nhan 3xx (vd them '/'), gui them SLASH_PROBES
# duong dan ngau nhien co '/' cuoi -> van tay rieng chi ap cho duong dan ket thuc bang '/'.
SLASH_PROBES = BEHAVIOR_MIN
_HEXRUN = re.compile(r"[0-9a-fA-F]{8,}")
_DIGITS = re.compile(r"\d+")
_WS = re.compile(r"\s+")


def origin_of(url):
    p = urlsplit(url)
    scheme = p.scheme.lower()
    return scheme, (p.hostname or "").lower(), p.port or DEFAULT_PORT.get(scheme)


def same_origin(location, request_url):
    return origin_of(urljoin(request_url, location)) == origin_of(request_url)


def is_crs_block(resp):
    if resp.get("status") != 403 or not CRS_BODY.search(resp.get("body_head") or ""):
        return False
    h = resp.get("headers") or {}
    return all(h.get(k) == v for k, v in CRS_HEADERS.items())


def _blocked(resp):
    return resp.get("status") == 429 or is_crs_block(resp)


def _loc_norm(resp, request_url, token=None):
    loc = resp.get("location")
    if not loc:
        return None
    absu = urljoin(request_url, loc)
    if token:
        absu = absu.replace(token, "{nx}")
    return absu


def fingerprint(samples):
    """samples: [(request_url, token, resp)] cho duong dan ngau nhien -> van tay soft-404 (rong neu tra 404 that):
    muc chinh xac moi mau + muc hanh vi neu >= BEHAVIOR_MIN mau cung chu ky."""
    fp = []
    for url, token, r in samples:
        st = r.get("status")
        if st is None or st == 404:
            continue
        fp.append({"status": st, "body_sha256": r.get("body_sha256"), "length": r.get("length"),
                   "location": _loc_norm(r, url, token)})
    b = behavior_fingerprint(samples)
    if b:
        fp.append(b)
    return fp


def _path_variants(rpath):
    v = {rpath, quote(rpath, safe=""), quote(rpath), quote_plus(rpath), html.escape(rpath), unquote(rpath)}
    v |= {x.lstrip("/") for x in list(v)} | {quote(rpath.lstrip("/"), safe="")}
    return sorted((x for x in v if x and x != "/"), key=len, reverse=True)


def nx_suffixes(token2):
    """Hau to cua cac duong dan ngau nhien hieu chuan (dung chung oracle + attacker): goc, .html, nhieu doan."""
    return ("", ".html", "/" + token2)


def body_shape(resp, request_url, token=None):
    """sha256 cua 'dang than': than dau HEAD_CMP ky tu, bo duong dan da hoi (moi dang ma hoa) + token, hex dai / so."""
    body = (resp.get("body_head") or "")[:HEAD_CMP]
    p = urlsplit(request_url).path or "/"
    if p != "/":
        for x in _path_variants(p):
            body = body.replace(x, "{nx}")
    if token:
        body = body.replace(token, "{nx}")
    body = _WS.sub(" ", _DIGITS.sub("0", _HEXRUN.sub("H", body))).strip()
    return hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()


def behavior_sig(resp, request_url, token=None, subst=True):
    """Chu ky hanh vi cua mot phan hoi (None: 404 that / khong phan hoi). subst=False: Location giu nguyen (khong thay
    duong dan da hoi -> {nx}); dung khi so khop de bat ca truong hop duong dan da hoi trung dich (vd /login -> /login)."""
    st = resp.get("status")
    if st is None or st == 404:
        return None
    if 300 <= st < 400:
        loc = urljoin(request_url, resp.get("location") or "")
        lp = urlsplit(loc)
        rpath = urlsplit(request_url).path or "/"
        lpath = lp.path or "/"
        if rpath != "/" and subst:
            for x in _path_variants(rpath):
                if x.startswith("/") and x in lpath:
                    lpath = lpath.replace(x, "{nx}", 1)
                    break
        if token:
            lpath = lpath.replace(token, "{nx}")
        s, h, pt = origin_of(loc)
        return ["redirect", st, f"{s}://{h}:{pt}", lpath]
    return ["body", st, body_shape(resp, request_url, token)]


def behavior_fingerprint(samples):
    """samples [(request_url, token, resp)] (>= BEHAVIOR_MIN) -> muc van tay hanh vi neu MOI mau cung chu ky."""
    if len(samples) < BEHAVIOR_MIN or any(_blocked(r) for _, _, r in samples):
        return None                     # mau bi chan (429 / trang CRS) -> khong ket luan van tay
    sigs = [behavior_sig(r, url, tok) for url, tok, r in samples]
    if sigs[0] is None or any(s != sigs[0] for s in sigs[1:]):
        return None
    return {"kind": "behavior", "sig": sigs[0], "n": len(samples)}


def slash_paths(token):
    """SLASH_PROBES duong dan ngau nhien co '/' cuoi: /tok/, /tok2/, /tok/tok2/."""
    t2 = token[::-1]
    return [f"/{token}/", f"/{t2}/", f"/{token}/{t2}/"][:SLASH_PROBES]


def needs_slash(samples):
    """Mau ngau nhien dang khong '/' (>= BEHAVIOR_MIN) deu 3xx -> can hieu chuan dang '/' cuoi."""
    sts = [r.get("status") for _, _, r in samples]
    return len(sts) >= BEHAVIOR_MIN and all(st is not None and 300 <= st < 400 for st in sts)


def slash_fingerprint(samples):
    """Van tay dang '/' cuoi: cac muc cua fingerprint(samples) gan form='slash' (chi ap cho duong dan ket thuc '/')."""
    if len(samples) < SLASH_PROBES or any(_blocked(r) for _, _, r in samples):
        return []
    return [dict(f, form="slash") for f in fingerprint(samples)]


def string_stems(path):
    """Goc chuoi theo doan (khong '/' cuoi) cua duong dan, tru chinh no: /api/a/b -> ['/api', '/api/a']."""
    segs = (urlsplit(path).path or "/").split("/")[1:]
    return ["/" + "/".join(segs[:i]) for i in range(1, len(segs)) if segs[i - 1]]


def sibling_candidates(observed, k=SIBLING_K, limit=SIBLING_MAX, done=()):
    """observed: [(url, resp, label)] mot origin -> [(goc chuoi, chu ky)] co >= k phan hoi exists cung chu ky tren duong
    dan bat dau bang goc (khac chinh goc). Thu tu tat dinh nhu prefix_candidates."""
    cnt = {}
    for url, resp, lab in observed:
        if lab != "exists":
            continue
        sig = behavior_sig(resp, url)
        if sig is None:
            continue
        for st in string_stems(urlsplit(url).path or "/"):
            cnt.setdefault((st, repr(sig)), [0, sig])[0] += 1
    order = sorted(((n, st, sig) for (st, _), (n, sig) in cnt.items() if n >= k),
                   key=lambda x: (-x[0], len(x[1]), x[1], repr(x[2])))
    out = []
    for n, st, sig in order:
        if st in done or any(p == st for p, _ in out):
            continue
        out.append((st, sig))
        if len(out) >= limit:
            break
    return out


def sibling_probe_paths(stem, token):
    """SIBLING_PROBES duong dan 'S<ngau nhien>' (noi THANG vao goc, khong '/'): S+tok, S+tok.html, S+tok/tok2."""
    return [f"{stem}{token}{s}" for s in nx_suffixes(token[::-1])][:SIBLING_PROBES]


def sibling_fingerprint(stem, samples):
    if len(samples) < SIBLING_PROBES or any(_blocked(r) for _, _, r in samples):
        return None
    sigs = [behavior_sig(r, url, tok) for url, tok, r in samples]
    if sigs[0] is None or any(s != sigs[0] for s in sigs[1:]):
        return None
    return {"kind": "sibling", "stem": stem, "sig": sigs[0], "n": len(samples)}


def matches_sibling(resp, request_url, f):
    path = urlsplit(request_url).path or "/"
    if not path.startswith(f["stem"]):
        return False
    if f["sig"][0] == "body" and "body_head" not in resp:
        return False
    if resp.get("status") != f["sig"][1]:
        return False
    return behavior_sig(resp, request_url) == f["sig"] or (
        f["sig"][0] == "redirect" and behavior_sig(resp, request_url, subst=False) == f["sig"])


def dir_prefixes(path):
    """Tien to thu muc (khong gom '/') cua mot duong dan: /api/a/b -> ['/api/', '/api/a/']."""
    segs = (urlsplit(path).path or "/").split("/")[1:-1]
    return ["/" + "/".join(segs[:i]) + "/" for i in range(1, len(segs) + 1) if segs[i - 1]]


def prefix_candidates(observed, k=PREFIX_K, limit=PREFIX_MAX, done=()):
    """observed: [(request_url, resp, label)] cua MOT origin -> [(tien to, chu ky)] co >= k phan hoi exists cung chu ky
    (duong dan nam DUOI tien to, khac chinh tien to). Thu tu tat dinh: nhieu phan hoi truoc, tien to ngan truoc; bo tien
    to trong `done` (da hieu chuan)."""
    cnt = {}
    for url, resp, lab in observed:
        if lab != "exists":
            continue
        sig = behavior_sig(resp, url)
        if sig is None:
            continue
        path = urlsplit(url).path or "/"
        for pre in dir_prefixes(path):
            if path != pre:
                key = (pre, repr(sig))
                cnt.setdefault(key, [0, sig])[0] += 1
    order = sorted(((n, pre, sig) for (pre, _), (n, sig) in cnt.items() if n >= k),
                   key=lambda x: (-x[0], len(x[1]), x[1], repr(x[2])))
    out = []
    for n, pre, sig in order:
        if pre in done or any(p == pre for p, _ in out):     # moi tien to mot lan (chu ky nhieu nhat); tien to con
            continue                                        # van duoc xet: tien to cha co the KHONG xac nhan
        out.append((pre, sig))
        if len(out) >= limit:
            break
    return out


def prefix_probe_paths(prefix, token):
    """PREFIX_PROBES duong dan ngau nhien duoi tien to (cung dang nx_suffixes: goc, .html, nhieu doan)."""
    t2 = token[::-1]
    return [f"{prefix}{token}{s}" for s in nx_suffixes(t2)][:PREFIX_PROBES]


def prefix_fingerprint(prefix, samples):
    """samples [(request_url, token, resp)] duoi tien to -> muc van tay {'kind': 'prefix'} neu MOI mau (>= PREFIX_PROBES)
    cung chu ky hanh vi (khong 404 that), nguoc lai None."""
    if len(samples) < PREFIX_PROBES or any(_blocked(r) for _, _, r in samples):
        return None                     # mau bi chan (429 / trang CRS) -> khong ket luan
    sigs = [behavior_sig(r, url, tok) for url, tok, r in samples]
    if sigs[0] is None or any(s != sigs[0] for s in sigs[1:]):
        return None
    return {"kind": "prefix", "prefix": prefix, "sig": sigs[0], "n": len(samples)}


def matches_prefix(resp, request_url, f):
    """Phan hoi nam DUOI tien to cua muc van tay va cung chu ky hanh vi."""
    path = urlsplit(request_url).path or "/"
    if not path.startswith(f["prefix"]) or path == f["prefix"]:
        return False
    if f["sig"][0] == "body" and "body_head" not in resp:
        return False
    if resp.get("status") != f["sig"][1]:
        return False
    return behavior_sig(resp, request_url) == f["sig"] or (
        f["sig"][0] == "redirect" and behavior_sig(resp, request_url, subst=False) == f["sig"])


def matches_fp(resp, request_url, fp, path):
    if not fp:
        return False
    st = resp.get("status")
    for f in fp:
        if f.get("form") == "slash" and not (urlsplit(request_url).path or "/").endswith("/"):
            continue                    # van tay dang '/' cuoi chi ap cho duong dan ket thuc '/'
        if f.get("kind") == "prefix":
            if matches_prefix(resp, request_url, f):
                return True
            continue
        if f.get("kind") == "sibling":
            if matches_sibling(resp, request_url, f):
                return True
            continue
        if f.get("kind") == "behavior":
            if f["sig"][0] == "body" and "body_head" not in resp:
                continue                  # khong co than (vd ket qua Nuclei) -> khong so dang than
            if st == f["sig"][1] and (behavior_sig(resp, request_url) == f["sig"] or
                                      (f["sig"][0] == "redirect" and behavior_sig(resp, request_url, subst=False) == f["sig"])):
                return True
            continue
        if st != f["status"]:
            continue
        if 300 <= st < 400:
            loc = _loc_norm(resp, request_url)
            if loc == f["location"] or (loc and f["location"] and
                                        loc.replace(path.lstrip("/"), "{nx}") == f["location"]):
                return True
        elif resp.get("body_sha256") == f["body_sha256"]:
            return True
    return False


def classify(resp, request_url, fp=None):
    """-> Label(label, detail). path lay tu request_url; '/' khong bao gio la soft404."""
    st = resp.get("status")
    if st is None:
        return Label("error", "no_response")
    if st == 429:
        return Label("blocked", "rate_limited")
    if is_crs_block(resp):
        return Label("blocked", "waf_crs")
    p = urlsplit(request_url)
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    if path != "/" and matches_fp(resp, request_url, fp, path):
        return Label("soft404", f"{_fp_kind(resp, request_url, fp)}_{st}")
    if st == 404:
        return Label("absent", "404")
    if 200 <= st < 300 or st in EXISTS_STATUS:
        return Label("exists", str(st))
    if 300 <= st < 400:
        loc = resp.get("location")
        if loc and same_origin(loc, request_url):
            return Label("exists", f"{st}_same_origin")
        return Label("redirect", f"{st}_cross_origin" if loc else f"{st}_no_location")
    if st in RELAXED_STATUS:
        return Label("relaxed_exists", f"http_{st}")
    return Label("error", f"http_{st}")


def _fp_kind(resp, request_url, fp):
    """Loai muc van tay da khop (de bao cao): prefix / sibling / slash / fp (van tay goc)."""
    for f in fp:
        if f.get("kind") == "prefix" and matches_prefix(resp, request_url, f):
            return "prefix"
        if f.get("kind") == "sibling" and matches_sibling(resp, request_url, f):
            return "sibling"
    if any(f.get("form") == "slash" for f in fp) and (urlsplit(request_url).path or "/").endswith("/") and \
            matches_fp(resp, request_url, [f for f in fp if f.get("form") == "slash"], urlsplit(request_url).path):
        return "slash"
    return "fp"


def is_relaxed(lab):
    """Q3: nhan relaxed_exists (DA qua kiem soft-404 trong classify). Chap nhan ca dang cu ('error', http_400/422/500/501)
    cua audit/GT lap truoc khi co nhan rieng -> doc lai offline khong doi ket qua."""
    if lab.label == "relaxed_exists":
        return True
    d = lab.detail or ""
    return lab.label == "error" and d.startswith("http_") and d[5:].isdigit() and int(d[5:]) in RELAXED_STATUS


def policy_label(lab):
    """Nhan chinh sach duoc thay: relaxed_exists -> 'error' (nhu truoc khi tach nhan). Chi bo cham thay relaxed."""
    return "error" if lab.label == "relaxed_exists" else lab.label


def is_listing(resp):
    body = resp.get("body_head") or ""
    return resp.get("status") == 200 and any(m in body for m in LISTING_MARKERS)


_HREF = re.compile(r'href="([^"#?]+)"', re.I)


def listing_entries(body, dir_path):
    """File/thu muc con TRUC TIEP trong trang liet ke (apache autoindex, serve-index), href resolve theo duong dan da hoi."""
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


VERSION_RX = r"[A-Za-z][\w.-]*/\d+(\.\d+)+"


def header_versions(headers, regex=VERSION_RX):
    out = {}
    rx = re.compile(regex)
    for k in ("server", "x-powered-by"):
        v = (headers or {}).get(k)
        if v and rx.search(v):
            out[k] = v
    return out
