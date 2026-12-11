"""GT v3 (notes/gt_v3_spec.md) - phan THUAN (khong Docker, khong mang): doc dump co dac quyen -> mau route (§2.1 R),
phan tang mot request oracle CHI tu log phia may chu (§2.3).

Nguon dump (chay trong container khi DUNG GT, range/gen/v2/gt/runtime/):
  express_preload.js + express_probe.js -> routes.json, req.jsonl   (Juice Shop, Ghost)
  wp_routes.php -> JSON; gt_wp_log.php (mu-plugin) -> req.jsonl       (WordPress)
Khong doc bat ky dau ra nao cua thu vien action (test: tests/test_gt_v3.py).

Diem dac ta CHUA quyet (RESULT 21b G1-G5): tham so -> du lieu moi, "gia tri nho nhat", tham so liet ke/tuy chon,
nguon S cho app Go, log proxy. Cac mau loai do duoc DANH DAU (param_kind) - KHONG tu chon gia tri o day.
"""
import re

TIERS = ("main", "auth_only", "waf_protected", "not_endpoint", "undetermined")
CATCH_ALL = {"*", "/*", "(.*)", "/(.*)"}
_LOGIN = re.compile(r"(?:^|[/?&=._-])(?:wp-)?(?:login|signin|sign-in)(?:$|[/?&=._-])", re.I)

# ---------------------------------------------------------------- Express (path-to-regexp 0.1.x cua express 4)
_EXP_PARAM = re.compile(r":(\w+)(\([^)]*\))?(\?)?")


def express_pattern(path):
    """'/api/Products/:id' -> ('/api/Products/{id}', [{'name','kind'}]). kind: data | enum | optional | regex.
    Tra None neu la route bat-tat-ca / khong literal."""
    if path is None or path in CATCH_ALL or "*" in path:
        return None
    params = []

    def rep(mo):
        name, rx, opt = mo.group(1), mo.group(2), mo.group(3)
        if opt:
            kind = "optional"
        elif rx and re.fullmatch(r"\(\\d\+\)", rx):
            kind = "number"
        elif rx and re.fullmatch(r"\([\w|]+\)", rx):
            kind = "enum"
        elif rx:
            kind = "regex"
        else:
            kind = "data"
        params.append({"name": name, "kind": kind})
        return "{" + name + "}"
    pat = _EXP_PARAM.sub(rep, path)
    if re.search(r"[()\\^$|+?]", pat):
        return None
    return pat, params


def express_candidates(dump):
    """routes.json -> danh sach mau GET (khu trung theo mau) + mount middleware literal (serve-index/static/…)."""
    out = {}
    for l in dump.get("layers", []):
        if l.get("path") is not None:
            if "get" not in (l.get("methods") or []) and "_all" not in (l.get("methods") or []):
                continue
            if l.get("full") is None:
                key = ("nonliteral", l.get("prefix"), l.get("path"))
                out.setdefault(key, {"pattern": None, "kind": "route", "raw": l.get("path"), "status": "non_literal"})
                continue
            ep = express_pattern(l["full"])
            if ep is None:
                continue                                    # bat-tat-ca: khong phai ung vien
            pat, params = ep
            out.setdefault(("route", pat), {"pattern": pat, "kind": "route", "raw": l["full"], "params": params,
                                            "handlers": l.get("handlers") or []})
        elif l.get("middleware") and l.get("mount_full"):
            pat = l["mount_full"]
            out.setdefault(("route", pat), {"pattern": pat, "kind": "mount", "raw": pat, "params": [],
                                            "handlers": [l["middleware"]]})
    return sorted(out.values(), key=lambda c: (c["pattern"] is None, c["pattern"] or "", c["kind"]))


def decide_express(recs):
    """Ban ghi req.jsonl cua MOT rid -> (tier, ly do). Lop CUOI cung xu ly request quyet dinh route khop."""
    layers = [r for r in recs if not r.get("end")]
    end = next((r for r in recs if r.get("end")), None)
    if not layers or end is None:
        return "undetermined", "no_app_log"
    st = end.get("status") or 0
    last = layers[-1]
    if last.get("route") is not None:
        specific = last["route"] not in CATCH_ALL and "*" not in last["route"]
        where = "route " + (last.get("base") or "") + last["route"]
    else:
        specific = bool((last.get("base") or "") + (last.get("lpath") or ""))
        where = "middleware %s@%s%s" % (last.get("name"), last.get("base") or "", last.get("lpath") or "")
    return _tier(specific, st, end.get("location"), where)


def _tier(specific, st, location, where):
    if st == 404:
        return "not_endpoint", "app_404 (%s)" % where
    if not specific:
        return "not_endpoint", "fallback (%s)" % where
    if st in (401, 403):
        return "auth_only", "auth_%d (%s)" % (st, where)
    if 300 <= st < 400 and location and _LOGIN.search(location):
        return "auth_only", "login_redirect (%s)" % where
    if 200 <= st < 400:
        return "main", where
    return "undetermined", "status_%d (%s)" % (st, where)


# ---------------------------------------------------------------- WordPress
_WP_GROUP = re.compile(r"\(\?P<(\w+)>[^()]*(?:\([^()]*\)[^()]*)*\)")


def wp_rest_pattern(route, prefix="wp-json"):
    """'/wp/v2/posts/(?P<id>[\\d]+)' -> '/wp-json/wp/v2/posts/{id}'; nhom khong ten / con regex -> None."""
    params = []

    def rep(mo):
        body = mo.group(0)
        kind = "number" if re.search(r"\\d|0-9", body) and not re.search(r"\\w|a-z", body) else "data"
        params.append({"name": mo.group(1), "kind": kind})
        return "{" + mo.group(1) + "}"
    pat = _WP_GROUP.sub(rep, route)
    if re.search(r"[()\\^$|+*?\[\]]", pat):
        return None
    return "/" + prefix.strip("/") + (pat if pat.startswith("/") else "/" + pat), params


def wp_candidates(dump):
    out = []
    pre = dump.get("rest_prefix") or "wp-json"
    out.append({"pattern": "/" + pre.strip("/"), "kind": "rest", "raw": "/", "params": []})
    for r in dump.get("rest", []):
        if "GET" not in r.get("methods", []) or r["route"] == "/":
            continue
        ep = wp_rest_pattern(r["route"], pre)
        if ep is None:
            out.append({"pattern": None, "kind": "rest", "raw": r["route"], "status": "non_literal"})
        else:
            out.append({"pattern": ep[0], "kind": "rest", "raw": r["route"], "params": ep[1]})
    for rx in sorted((dump.get("rewrite_rules") or {})):
        out.append({"pattern": None, "kind": "rewrite", "raw": rx, "status": "needs_instantiation (G1-G3)"})
    return out


def decide_wp(rec):
    """Ban ghi mu-plugin gt_wp_log.php cua MOT rid -> (tier, ly do)."""
    if not rec:
        return "undetermined", "no_app_log"
    st = rec.get("status") or 0
    if "rest_route" in rec:
        if rec.get("rest_code") == "rest_no_route":
            return "not_endpoint", "rest_no_route"
        return _tier(True, st, rec.get("location"), "rest " + rec["rest_route"])
    if "matched_rule" in rec or "is_404" in rec:
        if rec.get("is_404"):
            return "not_endpoint", "wp_404 (rule %s)" % rec.get("matched_rule")
        return _tier(True, st, rec.get("location"), "rule %s" % (rec.get("matched_rule") or "<home>"))
    # khong qua WP::parse_request: tep PHP truc tiep (wp-login.php, wp-admin/...) -> quyet dinh boi status cua chinh no
    return _tier(st != 404, st, rec.get("location"), "php_file " + rec.get("uri", ""))
