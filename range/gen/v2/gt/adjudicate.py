"""Quy tac phan xu cua oracle (ham thuan, test bang fixture).

Phan loai 1 phan hoi (KHONG theo redirect):
  exists        : 2xx / 401 / 403 / 405, hoac 3xx ve CHINH origin do (cung scheme+host+port)
  absent        : 404, hoac khop van tay soft-404 cua origin (tru '/')
  waf_blocked   : 403 do CRS chan (trang 403 cua nginx trong WAF) tren origin co WAF -> xu ly: hoi lai backend truc tiep
  rate_limited  : 429 -> xu ly: hoi lai backend truc tiep (bo qua proxy gioi han toc do)
  redirect_other: 3xx ra origin khac -> Location chi la UNG VIEN, khong tinh endpoint
  other         : status khac (400, 5xx...) -> loai, ghi ly do
  error         : khong co phan hoi HTTP
"""
import re
from urllib.parse import urljoin, urlsplit

EXISTS = {401, 403, 405}
DEFAULT_PORT = {"http": 80, "https": 443}
CRS_403 = re.compile(r"<title>403 Forbidden</title>.*<center>nginx", re.S | re.I)
LISTING_MARKERS = ("Index of /", "<title>listing directory", 'id="files"')
NX_TOKEN = "oracle-nx-"


def origin_of(url):
    p = urlsplit(url)
    scheme = p.scheme.lower()
    return scheme, (p.hostname or "").lower(), p.port or DEFAULT_PORT.get(scheme)


def same_origin(location, request_url):
    return origin_of(urljoin(request_url, location)) == origin_of(request_url)


def _loc_norm(resp, request_url, token=None):
    loc = resp.get("location")
    if not loc:
        return None
    absu = urljoin(request_url, loc)
    if token:
        absu = absu.replace(token, "{nx}")
    return absu


def fingerprint(samples):
    """samples: [(request_url, token, resp)] cho duong dan ngau nhien -> van tay soft-404 (neu co)."""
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
            # redirect ve cung cho (vd. /login) cho moi duong dan -> soft-404; thay path bang {nx} de so
            if loc == f["location"] or (loc and f["location"] and
                                        loc.replace(path.lstrip("/"), "{nx}") == f["location"]):
                return True
        elif resp.get("body_sha256") == f["body_sha256"]:
            return True
    return False


def classify(resp, request_url, path, fp=None, waf=False):
    st = resp.get("status")
    if st is None:
        return "error"
    if st == 429:
        return "rate_limited"
    if waf and st == 403 and CRS_403.search(resp.get("body_head") or ""):
        return "waf_blocked"
    if path != "/" and matches_fp(resp, request_url, fp, path):
        return "absent_soft404"
    if st == 404:
        return "absent"
    if 200 <= st < 300 or st in EXISTS:
        return "exists"
    if 300 <= st < 400:
        loc = resp.get("location")
        if loc and same_origin(loc, request_url):
            return "exists"
        return "redirect_other"
    return "other"


def is_listing(resp):
    body = resp.get("body_head") or ""
    return resp.get("status") == 200 and any(m in body for m in LISTING_MARKERS)


_HREF = re.compile(r'href="([^"#?]+)"', re.I)


def listing_entries(body, dir_path):
    """File/thu muc con TRUC TIEP trong trang liet ke (apache autoindex, serve-index). Khong de quy.
    href tuong doi duoc resolve nhu trinh duyet theo CHINH duong dan da yeu cau (serve-index tren '/ftp' -> 'ftp/x')."""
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


def wildcard_is_host(name, explicit_records, vhosts, resp_default, resp_name):
    """Ten chi tro qua wildcard KHONG phai host rieng tru khi co vhost rieng (phan hoi khac server mac dinh)."""
    if name in explicit_records or name in vhosts:
        return True
    if resp_name.get("status") is None:
        return False
    same = (resp_name.get("status") == resp_default.get("status")
            and resp_name.get("body_sha256") == resp_default.get("body_sha256"))
    return not same


def header_versions(headers, regex):
    out = {}
    rx = re.compile(regex)
    for k in ("server", "x-powered-by"):
        v = (headers or {}).get(k)
        if v and rx.search(v):
            out[k] = v
    return out
