"""Do phu route phia may chu: access log (proxy, ung dung, Zeek http.log) -> tap (method, origin, route) duy nhat;
do phu mot run = so mau route trong manifest da bi cham / tong so mau route trong manifest.

Nguon log: proxy (traefik JSON, nginx range_json, caddy JSON - co Host + cong), app (docker logs: Apache/Juice
combined, Grafana logfmt, Ghost, PHP built-in server), Zeek http.log (HTTP ro cho app khong co access log,
vd. Prometheus/MinIO truy cap truc tiep). Route chuan hoa bang gt.routes.normalize_route.
"""
import json, re

from v2.gt.routes import normalize_route, pattern_regex

_REQ = re.compile(r'"?\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/[^\s"]*)')
_LOGFMT = re.compile(r'\bmethod=(\w+)\b.*?\bpath=(\S+)')


def _strip_port(host):
    if host and host.startswith("["):
        return host
    return (host or "").split(":")[0].lower()


def parse_nginx_json(lines):
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        yield r["method"], r.get("scheme", "http"), _strip_port(r["host"]), int(r["port"]), r["uri"]


def parse_traefik_json(lines, entrypoints):
    """entrypoints: {'web': ('http', 80), 'websecure': ('https', 443), 'p9090': ('http', 9090), 'traefik': ...}."""
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        ep = entrypoints.get(r.get("entryPointName"))
        if not ep or "RequestMethod" not in r:
            continue
        yield r["RequestMethod"], ep[0], _strip_port(r.get("RequestHost")), ep[1], r.get("RequestPath", "/")


def parse_caddy_json(lines):
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        q = r.get("request") or {}
        if "method" not in q:
            continue
        tls = bool(q.get("tls"))
        host = q.get("host", "")
        port = int(host.rsplit(":", 1)[1]) if ":" in host and not host.startswith("[") else (443 if tls else 80)
        yield q["method"], "https" if tls else "http", _strip_port(host), port, q.get("uri", "/")


def parse_zeek_http(lines, only_resp=None):
    """only_resp: chi lay request toi cac IP nay (app truy cap truc tiep; luu luong qua proxy da co proxy log)."""
    fields = None
    for ln in lines:
        if ln.startswith("#fields"):
            fields = ln.rstrip("\n").split("\t")[1:]
            continue
        if ln.startswith("#") or not fields:
            continue
        rec = dict(zip(fields, ln.rstrip("\n").split("\t")))
        if rec.get("method", "-") == "-":
            continue
        if only_resp is not None and rec.get("id.resp_h") not in only_resp:
            continue
        host = rec.get("host", "-")
        host = rec["id.resp_h"] if host == "-" else host
        yield rec["method"], "http", _strip_port(host), int(rec["id.resp_p"]), rec.get("uri", "/")


def parse_app_log(lines):
    """Log ung dung khong co Host: tra (method, target). Gan origin do ben goi (container -> origin)."""
    for ln in lines:
        m = _LOGFMT.search(ln) or _REQ.search(ln)
        if m:
            yield m.group(1).upper(), m.group(2)


def resolve_origin(scheme, host, port, origins):
    """Ten -> origin 'scheme://host:port'. Origin gan IP (dashboard/server mac dinh) nhan moi ten cung scheme+cong."""
    key = f"{scheme}://{host}:{port}"
    if key in origins:
        return key
    for o in origins:
        s, rest = o.split("://", 1)
        h, p = rest.rsplit(":", 1)
        if s == scheme and int(p) == port and re.match(r"^\d+\.\d+\.\d+\.\d+$", h):
            return o
    return None


def touched_set(records, origins):
    """records: (method, scheme, host, port, target) -> {(method, origin, route)} (bo request ngoai manifest origin)."""
    out = set()
    for method, scheme, host, port, target in records:
        o = resolve_origin(scheme, host, port, origins)
        if o:
            out.add((method.upper(), o, normalize_route(target)))
    return out


def coverage(touched, patterns, methods=("GET", "HEAD")):
    """patterns: {origin: [mau route]}. Mau duoc 'cham' neu co route (method GET/HEAD) cung origin khop regex."""
    per, cov, tot = {}, 0, 0
    by_origin = {}
    for method, o, route in touched:
        if method in methods:
            by_origin.setdefault(o, set()).add(route)
    for o, pats in patterns.items():
        routes = by_origin.get(o, set())
        hit = [p for p in pats if any(pattern_regex(p).match(r) for r in routes)]
        per[o] = {"covered": len(hit), "total": len(pats)}
        cov += len(hit)
        tot += len(pats)
    return {"covered": cov, "total": tot, "ratio": round(cov / tot, 4) if tot else 0.0, "per_origin": per}
