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
        elif rx and re.fullmatch(r"\([\w|-]+\)", rx):
            kind = "enum"
        elif rx:
            kind = "regex"
        else:
            kind = "data"
        params.append({"name": name, "kind": kind, **({"alts": rx[1:-1].split("|")} if kind == "enum" else {})})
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
    # layer NOI BO cua mot route (handler trong route.stack: khong route, khong lpath) -> thuoc route dung truoc no
    layers = [r for r in recs if not r.get("end") and (r.get("route") is not None or r.get("lpath") is not None)]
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
        where = "middleware %s@%s" % (last.get("name"), (last.get("base") or "") or (last.get("lpath") or ""))
    return _tier(specific, st, end.get("location"), where)


def _tier(specific, st, location, where, app_log=True):
    """§2.3. app_log=True: route khop doc tu log/bang dinh tuyen CUA APP -> moi status (tru 404/401/403/redirect dang
    nhap) la GT chinh (route cu the khop). app_log=False (chi log proxy, route tu danh sach S/F): 5xx co the do proxy
    -> khong xac dinh."""
    if st == 404:
        return "not_endpoint", "app_404 (%s)" % where
    if not specific:
        return "not_endpoint", "fallback (%s)" % where
    if st in (401, 403):
        return "auth_only", "auth_%d (%s)" % (st, where)
    if 300 <= st < 400 and location and _LOGIN.search(location):
        return "auth_only", "login_redirect (%s)" % where
    if 200 <= st < 500 or (app_log and st >= 500):
        return "main", where if 200 <= st < 400 else "%s, status %d" % (where, st)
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


# ---------------------------------------------------------------- the hien mau (G1-G3, Nhat ky dac ta 11/12)
def norm_pattern(p):
    return p if p == "/" else p.rstrip("/") or "/"


def instance(pattern, params, values):
    """Mau {x} -> (duong dan, None) hoac (None, ly do trung tinh). params: [{'name','kind','alts'?}].
    optional -> bo doan (G3); enum -> phan tu DAU (G3); con lai -> values[name] (G1/G2, bang v3_params)."""
    path = pattern
    for prm in params or []:
        n, k = prm["name"], prm["kind"]
        if k == "optional":
            path = re.sub(r"/?\{" + n + r"\}", "", path, count=1)
        elif k == "enum":
            path = path.replace("{" + n + "}", prm["alts"][0], 1)
        elif values.get(n) is not None:
            path = path.replace("{" + n + "}", str(values[n]), 1)
        else:
            return None, f"param_not_in_map:{n}"
    if "{" in path:
        return None, "unresolved_param"
    return (path.replace("//", "/") or "/"), None


def _match_paren(rx, i):
    depth = 0
    j = i
    while j < len(rx):
        c = rx[j]
        if c == "\\":
            j += 2
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    raise ValueError("ngoac khong dong")


def _count_capturing(rx):
    n, i = 0, 0
    while i < len(rx):
        if rx[i] == "\\":
            i += 2
            continue
        if rx[i] == "(" and not rx.startswith("(?", i):
            n += 1
        i += 1
    return n


def wp_rewrite_instance(rule, query, qvals):
    """Rewrite rule WP (regex -> 'index.php?var=$matches[k]...') -> (duong dan, None) | (None, ly do).
    G3: nhom/ky tu tuy chon -> bo; nhom liet ke literal -> phan tu DAU; nhom khac -> gia tri query var (G1/G2)."""
    var_of = {int(k): v for v, k in re.findall(r"(\w+)=\$matches\[(\d+)\]", query or "")}
    rx = rule[1:] if rule.startswith("^") else rule
    rx = rx[:-1] if rx.endswith("$") and not rx.endswith("\\$") else rx
    out, idx = [], [0]

    def walk(r):
        i = 0
        while i < len(r):
            c = r[i]
            if c == "(":
                j = _match_paren(r, i)
                inner = r[i + 1:j]
                q = r[j + 1] if j + 1 < len(r) else ""
                cap = not inner.startswith("?")
                if q in ("?", "*"):
                    idx[0] += _count_capturing(r[i:j + 1])          # tuy chon -> bo (G3)
                    i = j + 2
                    continue
                if q == "+":
                    raise ValueError("lap +")
                if cap:
                    idx[0] += 1
                    if re.fullmatch(r"[\w-]+(?:\|[\w-]+)+", inner):
                        out.append(inner.split("|")[0])            # liet ke -> phan tu dau (G3)
                        idx[0] += _count_capturing(inner)
                    else:
                        v = qvals.get(var_of.get(idx[0]))
                        if v is None:
                            raise LookupError(var_of.get(idx[0]) or f"nhom{idx[0]}")
                        out.append(str(v))
                        idx[0] += _count_capturing(inner)
                else:
                    walk(inner[2:] if inner.startswith("?:") else inner)
                i = j + 1
            elif c == "\\":
                out.append(r[i + 1])
                i += 2
            elif c in ".[]*+^$|{}":
                raise ValueError("ky tu regex " + c)
            elif i + 1 < len(r) and r[i + 1] == "?":
                i += 2                                              # ky tu tuy chon (vd '/?') -> bo (G3)
            else:
                out.append(c)
                i += 1
    try:
        walk(rx)
    except LookupError as e:
        return None, f"query_var_not_in_map:{e.args[0]}"
    except ValueError as e:
        return None, f"regex_unsupported:{e.args[0]}"
    path = "/" + "".join(out)
    try:
        if not re.fullmatch(rule.lstrip("^").rstrip("$"), path[1:]):
            return None, "instance_does_not_match_rule"
    except re.error:
        return None, "regex_unsupported"
    return path, None
