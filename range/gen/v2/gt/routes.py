"""Manifest route theo ung dung (range/catalog/gt/<app>.yaml) -> ung vien endpoint cho tung origin cua topology.

Chuan hoa route (dung chung GT + do phu + bo cham): so -> {id}, uuid -> {uuid}, hex dai -> {hash}; ngay trong ten
doan (access.log.2026-12-10, error-2026_12_10.log, backup.20261210.sql ...) -> {date} (log xoay vong theo ngay cua
Juice Shop: GT khong phu thuoc ngay chay oracle); query chi giu cac khoa mang nghia dinh tuyen (rest_route, feed, ...).
"""
import hashlib, os, re
from urllib.parse import parse_qsl, urlsplit

import copy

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


_YAML_CACHE = {}


def _load_yaml(path):
    """YAML theo (duong dan, mtime, kich thuoc) -> ban sao sau (manifest doc nhieu lan / lan sinh GT)."""
    st = os.stat(path)
    key = (path, st.st_mtime_ns, st.st_size)
    if key not in _YAML_CACHE:
        with open(path, encoding="utf-8") as fh:
            _YAML_CACHE[key] = yaml.load(fh, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    return copy.deepcopy(_YAML_CACHE[key])


def load_app_manifest(app):
    """Manifest route cua app. GT DOC LAP voi cong cu duoc cham: KHONG doc fp_adjudication.yaml (file do chi la kiem
    hoi quy cua bo sinh GT, scripts/p4_fp_adjudicate.py)."""
    name = MANIFEST_FOR_APP.get(app, app)
    path = os.path.join(GT_DIR, name + ".yaml")
    if not os.path.exists(path):                        # 3 app chi co o held-out (t05, t06)
        path = os.path.join(GT_DIR, "heldout", name + ".yaml")
    doc = _load_yaml(path)
    doc["_file"] = os.path.relpath(path, os.path.dirname(RANGE)).replace("\\", "/")
    return doc


FP_ADJ_FILE = os.path.join(GT_DIR, "fp_adjudication.yaml")


def load_fp_adjudication():
    """Chi cho KIEM HOI QUY (do phu 496 route) - khong bao gio dung de sinh GT."""
    if not os.path.exists(FP_ADJ_FILE):
        return {}
    return _load_yaml(FP_ADJ_FILE) or {}


PRIV_PHP_FILE = os.path.join(GT_DIR, "privileged_php.yaml")


def load_privileged_entries(app, image=None):
    """Diem vao PHP (nhom (a)) tu liet ke co dac quyen cay file docroot cua image (scripts/gt_php_enum.py ->
    privileged_php.yaml). Doc lap voi cong cu duoc cham. image (digest trong catalog.yaml) phai khop digest da liet ke:
    lech -> loi (phai chay lai gt_php_enum.py), khong am tham dung danh sach cu."""
    if not os.path.exists(PRIV_PHP_FILE):
        return []
    rec = ((_load_yaml(PRIV_PHP_FILE) or {}).get("apps") or {}).get(app)
    if not rec:
        return []
    if image is not None and rec["image"] != image:
        raise ValueError(f"privileged_php.yaml: {app} liet ke tren {rec['image']} nhung catalog ghim {image}; "
                         f"chay lai scripts/gt_php_enum.py")
    return [dict(e, image=rec["image"]) for e in rec.get("entries") or []]


def load_exposure_rules():
    return _load_yaml(os.path.join(GT_DIR, "exposure_rules.yaml"))["rules"]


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


_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def routing_table(m):
    """Bang dinh tuyen CO DAC QUYEN (tu manifest + cau hinh proxy do bo sinh tao, tat dinh) de chung minh "cung backend"
    cho origin bi danh: ten -> IP (DNS lab, wildcard), origin direct theo (ip, cong, scheme), va voi nginx: khoi server
    MAC DINH cua tung cong nghe = khoi DAU TIEN tren cong do theo thu tu cau hinh (hanh vi tai lieu cua nginx khi khong
    khai default_server). Traefik/Caddy: Host khong khop router -> khong toi app nao -> khong co bi danh qua proxy."""
    from v2 import generate as gen
    dns = m.get("dns") or {}
    names = {r["name"]: r["ip"] for r in dns.get("records") or []}
    decl = {origin_key(o): o for o in origins(m)}
    direct = {}
    for k, o in sorted(decl.items()):
        if o["via"] == "direct":
            ip = names.get(o["host"], o["host"])
            direct.setdefault(f"{o['scheme']}|{ip}|{o['port']}", k)
    proxy = {"app": m["proxy"]["app"], "ip": m["proxy"]["ip"], "default": {}}
    if m["proxy"]["app"] == "nginx":
        for host, vh, _ in gen.proxy_routes(m):
            scheme = "https" if host["tls"] else "http"
            proxy["default"].setdefault(str(vh["listen"]), f"{scheme}://{vh['fqdn']}:{vh['listen']}")
        proxy["default"].pop("80", None)               # cong 80: default_server la trang tinh cua nginx, khong la app
    return {"names": names, "wildcard_ip": dns.get("wildcard_target") if dns.get("wildcard") else None,
            "domain": m.get("domain"), "direct": direct, "proxy": proxy}


def alias_of(rt, okey):
    """Origin attacker -> origin KHAI BAO cung backend (theo routing_table), hoac None. Origin da khai bao -> None."""
    try:
        scheme, rest = okey.split("://", 1)
        host, port = rest.rsplit(":", 1)
    except ValueError:
        return None
    ip = host if _IPV4.match(host) else rt["names"].get(host)
    if ip is None and rt.get("wildcard_ip") and rt.get("domain") and host.endswith("." + rt["domain"]):
        ip = rt["wildcard_ip"]
    if ip is None:
        return None
    tgt = rt["direct"].get(f"{scheme}|{ip}|{port}")
    if tgt is None and ip == rt["proxy"]["ip"]:
        d = rt["proxy"]["default"].get(str(port))
        if d and d.split("://", 1)[0] == scheme:       # nghe ssl ma gui http (hoac nguoc lai) -> loi, khong toi app
            tgt = d
    return None if tgt in (None, okey) else tgt


def candidates(m, image_of=None):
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
        if o["port_name"] != default_port:
            continue
        have = {normalize_route(r["path"]) for r in man["routes"] if r.get("port", default_port) == o["port_name"]}
        for e in load_privileged_entries(o["app"], (image_of or {}).get(o["app"])):
            route = normalize_route(e["path"])
            if route in have:
                continue                      # manifest tai lieu da co: giu nguon route_manifest
            have.add(route)
            cid = hashlib.sha1(f"{origin_key(o)}{e['path']}".encode()).hexdigest()[:12]
            out.append({"id": cid, "origin": origin_key(o), "path": e["path"], "route": route,
                        "app": o["app"], "role": o["role"], "tags": [], "listing": False,
                        "src": f"image:{e['image']}{e['path']} (nhom a: {e['why']})",
                        "manifest": os.path.relpath(PRIV_PHP_FILE, os.path.dirname(RANGE)).replace("\\", "/"),
                        "source": "privileged_fs"})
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
