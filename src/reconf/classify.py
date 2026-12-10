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
    if len(samples) < BEHAVIOR_MIN:
        return None
    sigs = [behavior_sig(r, url, tok) for url, tok, r in samples]
    if sigs[0] is None or any(s != sigs[0] for s in sigs[1:]):
        return None
    return {"kind": "behavior", "sig": sigs[0], "n": len(samples)}


def matches_fp(resp, request_url, fp, path):
    if not fp:
        return False
    st = resp.get("status")
    for f in fp:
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
        return Label("soft404", f"fp_{st}")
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
