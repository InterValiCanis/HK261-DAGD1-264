"""Manifest route theo ung dung (range/catalog/gt/<app>.yaml) -> ung vien endpoint cho tung origin cua topology.

Chuan hoa route (dung chung GT + do phu + bo cham): so -> {id}, uuid -> {uuid}, hex dai -> {hash}; ngay trong ten
doan (access.log.2026-12-10, error-2026_12_10.log, backup.20261210.sql ...) -> {date} (log xoay vong theo ngay cua
Juice Shop: GT khong phu thuoc ngay chay oracle); query chi giu cac khoa mang nghia dinh tuyen (rest_route, feed, ...).
"""
import hashlib, os, re
from urllib.parse import parse_qsl, urlsplit

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
RANGE = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
GT_DIR = os.path.join(RANGE, "catalog", "gt")
MANIFEST_FOR_APP = {"nginx": "static"}
PRIMARY_PORT = {"minio": "api"}
STATIC_EXT = (".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf",
              ".eot", ".map", ".webp", ".avif", ".bmp")
ROUTE_QUERY_KEYS = {"rest_route", "feed", "p", "page_id", "cat", "author", "route", "sitemap", "file", "attachment_id"}

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX = re.compile(r"^[0-9a-f]{16,}$", re.I)
_NUM = re.compile(r"^\d+$")
# Ngay lich (nam 19xx/20xx, thang 01-12, ngay 01-31) trong mot doan: YYYY-MM-DD, YYYY_MM_DD, YYYY.MM.DD (cung dau
# phan cach) hoac YYYYMMDD; khong dinh voi chu so ke ben. Doan TOAN so van la {id} (kiem truoc).
_DATE = re.compile(r"(?<!\d)(?:19|20)\d{2}(?:([-_.])(?:0[1-9]|1[0-2])\1(?:0[1-9]|[12]\d|3[01])|"
                   r"(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))(?!\d)")


def _norm_seg(seg):
    if _NUM.match(seg):
        return "{id}"
    if _UUID.match(seg):
        return "{uuid}"
    if _HEX.match(seg):
        return "{hash}"
    return _DATE.sub("{date}", seg)


def normalize_route(target):
    """'/api/Products/12?x=1&p=5' -> '/api/Products/{id}?p={id}'. Bo dau '/' cuoi (tru '/')."""
    parts = urlsplit(target if target.startswith("/") else "/" + target)
    path = parts.path or "/"
    segs = [_norm_seg(s) for s in path.split("/")]
    path = "/".join(segs)
    if path != "/":
        path = path.rstrip("/") or "/"
    q = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if k not in ROUTE_QUERY_KEYS:
            continue
        if k == "rest_route":
            v = normalize_route(v).split("?")[0]
        elif _NUM.match(v):
            v = "{id}"
        elif k == "file":
            v = "*"
        q.append((k, v))
    return path + ("?" + "&".join(f"{k}={v}" for k, v in sorted(q)) if q else "")


def mask_dates(path):
    """Chi thay ngay (-> {date}) trong phan duong dan, giu nguyen phan khac (sample_path cua GT bat bien theo ngay)."""
    parts = urlsplit(path if path.startswith("/") else "/" + path)
    p = "/".join(s if _NUM.match(s) else _DATE.sub("{date}", s) for s in parts.path.split("/"))
    return p + ("?" + parts.query if parts.query else "")


def is_static(path):
    return urlsplit(path).path.lower().endswith(STATIC_EXT)


def pattern_regex(pattern):
    """Mau route -> regex: {x} khop placeholder hoac 1 doan; * 1 doan; ** nhieu doan. So khop tren route DA chuan hoa."""
    norm = normalize_route(pattern.replace("**", "\0").replace("*", "\1"))
    out, i = [], 0
    while i < len(norm):
        c = norm[i]
        if c == "\0":
            out.append(".*")
        elif c == "\1":
            out.append(r"[^/?&]*")
        elif c == "{":
            j = norm.index("}", i)
            out.append(r"(?:\{[a-z]+\}|[^/?&]+)")
            i = j
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def load_app_manifest(app):
    name = MANIFEST_FOR_APP.get(app, app)
    path = os.path.join(GT_DIR, name + ".yaml")
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    doc["_file"] = os.path.relpath(path, os.path.dirname(RANGE)).replace("\\", "/")
    apps = load_fp_adjudication().get("apps") or {}
    extra = apps.get(app) or apps.get(name) or []
    dp = PRIMARY_PORT.get(app, "http")
    have = {(normalize_route(r["path"]), r.get("port", dp)) for r in doc.get("routes") or []}
    for r in extra:              # kiem toan GT (phan xu FP vong 0): route co that nhung manifest thieu
        if (normalize_route(r["path"]), r.get("port", dp)) not in have:
            doc.setdefault("routes", []).append(dict(r))
    return doc


FP_ADJ_FILE = os.path.join(GT_DIR, "fp_adjudication.yaml")


def load_fp_adjudication():
    if not os.path.exists(FP_ADJ_FILE):
        return {}
    with open(FP_ADJ_FILE, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_exposure_rules():
    with open(os.path.join(GT_DIR, "exposure_rules.yaml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)["rules"]


def _instantiate(path, sample):
    for k, v in (sample or {}).items():
        path = path.replace("{" + k + "}", str(v))
    return path


def _when_ok(route, host, manifest):
    w = route.get("when")
    if not w:
        return True
    sd = manifest.get("seed_data", {}).get(host["role"], {})
    plain = sd.get("permalinks") == "plain"
    return (w == "plain") == plain


def origins(m):
    """Moi origin (scheme, host, port) phuc vu noi dung that, kem app + ten cong app + duong vong backend (dac quyen)."""
    out = []
    for h in m["hosts"]:
        if h["vhosts"]:
            for vh in h["vhosts"]:
                out.append({"scheme": vh["scheme"], "host": vh["fqdn"], "port": vh["listen"], "app": h["app"],
                            "role": h["role"], "port_name": vh["port_name"], "via": "proxy", "waf": bool(h.get("waf")),
                            "rate_limited": bool(m["proxy"]["options"].get("rate_limit")),
                            "backend": {"scheme": "http", "connect": h["ip"], "port": vh["upstream_port"],
                                        "host": vh["fqdn"]}})
        else:
            for g in h["dns"]:
                for pn in g["ports"]:
                    out.append({"scheme": "http", "host": g["fqdn"], "port": h["ports"][pn], "app": h["app"],
                                "role": h["role"], "port_name": pn, "via": "direct", "waf": False,
                                "rate_limited": False, "backend": None})
    p = m["proxy"]
    if p["app"] == "traefik" and p["options"].get("dashboard"):
        out.append({"scheme": "http", "host": p["ip"], "port": 8080, "app": "traefik", "role": "proxy",
                    "port_name": "dashboard", "via": "proxy-dashboard", "waf": False, "rate_limited": False,
                    "backend": None})
    if any(e["via"] == "proxy-default" for e in m["endpoints"]):
        out.append({"scheme": "http", "host": p["ip"], "port": 80, "app": "nginx", "role": "proxy",
                    "port_name": "http", "via": "proxy-default", "waf": False, "rate_limited": False,
                    "backend": None})
    return out


def origin_key(o):
    return f"{o['scheme']}://{o['host']}:{o['port']}"


def candidates(m):
    """Ung vien endpoint (moi muc manifest route x origin phu hop). Muc khong GET -> khong sinh (oracle chi GET)."""
    hosts = {h["role"]: h for h in m["hosts"]}
    out = []
    for o in origins(m):
        man = load_app_manifest(o["app"])
        default_port = PRIMARY_PORT.get(o["app"], "http") if o["app"] != "traefik" else "dashboard"
        for r in man["routes"]:
            if r.get("port", default_port) != o["port_name"]:
                continue
            host = hosts.get(o["role"], {"role": o["role"]})
            if not _when_ok(r, host, m):
                continue
            if r.get("method", "GET") != "GET":
                continue
            path = _instantiate(r["path"], r.get("sample"))
            cid = hashlib.sha1(f"{origin_key(o)}{path}".encode()).hexdigest()[:12]
            out.append({"id": cid, "origin": origin_key(o), "path": path, "route": normalize_route(r["path"]),
                        "app": o["app"], "role": o["role"], "tags": list(r.get("tags", [])),
                        "listing": bool(r.get("listing")), "src": r.get("src", man.get("src_default", man["source"])),
                        "manifest": man["_file"],
                        **({"source": "fp_adjudication", "evidence": r.get("evidence")}
                           if r.get("source") == "fp_adjudication" else {})})
    return out


def coverage_patterns(m, gt_endpoints):
    """Mau route cua manifest cho do phu: endpoint GT (route) + coverage_only (static/noi dung seed) theo origin."""
    pats = {}
    for e in gt_endpoints:
        pats.setdefault(e["attributes"]["origin"], set()).add(e["attributes"]["route"])
    for o in origins(m):
        man = load_app_manifest(o["app"])
        default_port = PRIMARY_PORT.get(o["app"], "http") if o["app"] != "traefik" else "dashboard"
        for c in man.get("coverage_only") or []:
            if c.get("port", default_port) == o["port_name"]:
                pats.setdefault(origin_key(o), set()).add(c["pattern"])
    return {k: sorted(v) for k, v in pats.items()}
