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
"""
import re
from collections import namedtuple
from urllib.parse import urljoin, urlsplit

LABELS = ("exists", "absent", "soft404", "redirect", "blocked", "relaxed_exists", "error")
Label = namedtuple("Label", "label detail")

EXISTS_STATUS = {401, 403, 405}
RELAXED_STATUS = {400, 422, 500, 501}      # Q3: gt_relaxed (route ton tai nhung thieu tham so)
DEFAULT_PORT = {"http": 80, "https": 443}
CRS_BODY = re.compile(r"<title>403 Forbidden</title>.*<center>nginx</center>", re.S | re.I)
CRS_HEADERS = {"access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS"}
LISTING_MARKERS = ("Index of /", "<title>listing directory", 'id="files"')
NX_TOKEN = "nx-"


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
    """samples: [(request_url, token, resp)] cho duong dan ngau nhien -> van tay soft-404 (rong neu tra 404 that)."""
    fp = []
    for url, token, r in samples:
        st = r.get("status")
        if st is None or st == 404:
            continue
        fp.append({"status": st, "body_sha256": r.get("body_sha256"), "length": r.get("length"),
                   "location": _loc_norm(r, url, token)})
    return fp


def matches_fp(resp, request_url, fp, path):
    if not fp:
        return False
    st = resp.get("status")
    for f in fp:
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
