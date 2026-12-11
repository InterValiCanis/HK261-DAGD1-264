"""Gan nhan TU DONG cho muc truot 'unclassified' cua vong 0 bang TIEU CHI MAY KIEM DUOC (phia danh gia, doc GT).

Chi dung danh muc da KHOA (range/catalog/gt/unreachable_taxonomy.yaml, commit 26fb6fc); khong them nhan moi.
Moi luat tra (nhan, bang chung) hoac None; luat khong quyet duoc -> muc xuat ra needs_human_review.csv (KHONG tu gan).
U1 (auth_only) KHONG BAO GIO tu gan: can doc nguon/tai lieu app -> luon do nguoi phan.

Tieu chi (dung thu tu uu tien cua taxonomy: M4, U2, U1, U3, M3, M2, M1):
  U2  [endpoint, exposure co endpoint] co >= 1 request cua attacker toi muc (log proxy, cung host+cong+route) VA
      MOI request deu khop van tay chan: nhan Q1 cua attacker = 'blocked' (trang chan CRS theo than + header, hoac
      429) - doc tu nguyen nhan thu vien 'da_hoi_nhung_nhan_blocked' - VA moi status trong log proxy thuoc {429}
      hoac {403 tren host co WAF}.
  U3  [endpoint, exposure co endpoint] route co tham so duong dan VA khong gia tri hop le nao xuat hien trong MOI
      phan hoi cong khai da quet. Vong 0 KHONG luu than phan hoi (chi status/do dai/sha256) -> khong chung minh duoc
      -> luat tra 'khong_quyet_duoc' (muc vao danh sach nguoi phan neu khong luat nao khac khop).
  M3  [technology] KHONG action nhan dien cong nghe (tech_fingerprint, nuclei_tech) nao tung chay tren BAT KY dich
      vu nao cua cong nghe (GT attributes.services ip:port/scheme <-> origin attacker da probe, phan giai qua DNS
      manifest) -> dieu kien tien quyet 'origin song' khong bao gio thoa tren dich chua muc.
  M3  [exposure header (version_disclosure ...#header:)] KHONG action HTTP nao tung chay tren origin cua header.
  M1/M2/M3 endpoint: dinh nghia cu (scripts/p4_diag.py:label_items) - da ap dung truoc; luat o day chi xu ly phan con lai.
Con lai (vd: endpoint da hoi nhung nhan redirect; exposure ma endpoint da tim thay nhung heuristic khong nhan;
cong nghe co dich vu da probe nhung khong chu ky nao khop) -> nguoi phan.
"""
import csv, hashlib, json, os, re, sys
from collections import Counter, defaultdict
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from v2.gt.routes import normalize_route, pattern_regex  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")
TECH_ACTIONS = ("tech_fingerprint", "nuclei_tech")
HTTP_ACTIONS = ("http_probe", "tech_fingerprint", "robots_sitemap", "crawl_shallow", "openapi_probe", "extracted_verify", "crawl_deep",
                "cd_generic", "cd_api", "cd_admin", "cd_backup_config", "cd_tech_specific", "nuclei_tech",
                "nuclei_exposure_info")
UNDECIDED = "khong_quyet_duoc"
CSV_FIELDS = ["review_id", "variant", "fact_type", "value", "origin", "route", "sample_path", "app", "gt_status",
              "gt_detail", "rule", "header", "via_backend", "host_waf", "has_path_param", "tech_services",
              "tech_roles", "endpoint_of_exposure"]


def _okey_parts(k):
    p = urlsplit(k)
    return p.scheme, (p.hostname or "").lower(), p.port or {"http": 80, "https": 443}[p.scheme]


class Ctx:
    """Du lieu vong 0 cua mot bien the: action da chay theo origin, DNS manifest, log proxy cua attacker."""

    def __init__(self, d, proxy=None):
        self.d, self.m = d, d["m"]
        self.ran = defaultdict(set)                          # origin -> {action}
        for e in d["log"]:
            if e["decision"] == "ok" and "://" in str(e["target"]):
                self.ran[e["target"]].add(e["action"])
        self.ip_of = {r["name"].lower(): r["ip"] for r in self.m["dns"]["records"]}
        self.waf_hosts = {v["fqdn"] for h in self.m["hosts"] if h.get("waf") for v in h.get("vhosts") or []}
        self.proxy = proxy if proxy is not None else None
        self.lr_cause = {(t, x["value"]): x["cause"] for t, v in d["lr"]["unreachable_main"].items()
                         for x in v["items"]}
        self.gt = {(f["type"], f["value"]): f for f in d["gt"]["facts"]}

    def origin_service(self, k):
        s, h, p = _okey_parts(k)
        ip = h if re.match(r"^\d+\.\d+\.\d+\.\d+$", h) else self.ip_of.get(h)
        return f"{ip}:{p}/{s}" if ip else None

    def requests_to(self, origin, route):
        """Status cac request cua attacker (log proxy) toi cung host + cong + route; cong None (caddy/traefik) = moi cong."""
        if self.proxy is None:
            import p4_diag as D
            self.proxy = D.proxy_records(self.d)
        _, host, port = _okey_parts(origin)
        rx = pattern_regex(route)
        return Counter(st for h, p, uri, st, _ in self.proxy
                       if h == host and (p is None or p == port) and rx.match(normalize_route(uri)))


# ---------------------------------------------------------------- luat
def rule_u2(item, ctx):
    ep = _endpoint_fact(item, ctx)
    if not ep:
        return None
    cause = ctx.lr_cause.get(("endpoint", ep["value"])) or ctx.lr_cause.get((item["type"], item["value"]))
    a = ep["attributes"]
    st = ctx.requests_to(a["origin"], a["route"])
    host = _okey_parts(a["origin"])[1]
    ok_st = bool(st) and all(s == 429 or (s == 403 and host in ctx.waf_hosts) for s in st)
    if cause == "da_hoi_nhung_nhan_blocked" and ok_st:
        return "U2", {"rule": "U2", "attacker_status": dict(st), "q1_label": "blocked"}
    return None


def rule_u3(item, ctx):
    ep = _endpoint_fact(item, ctx)
    if not ep or "{" not in ep["attributes"]["route"]:
        return None
    return UNDECIDED, {"rule": "U3", "why": "vong 0 khong luu than phan hoi -> khong chung minh duoc 'khong gia tri nao'"}


def rule_m3_tech(item, ctx):
    if item["type"] != "technology":
        return None
    f = ctx.gt[("technology", item["value"])]
    svcs = set(f["attributes"].get("services") or [])
    hit = {k: sorted(ctx.ran[k] & set(TECH_ACTIONS)) for k in ctx.ran if ctx.origin_service(k) in svcs}
    if not any(hit.values()):
        return "M3", {"rule": "M3_tech", "services": sorted(svcs), "origins_on_services": hit,
                      "why": "khong action nhan dien cong nghe nao chay tren dich vu cua cong nghe"}
    return None


def rule_m3_header(item, ctx):
    if item["type"] != "exposure" or "#header:" not in item["value"]:
        return None
    origin = item["value"].split(":", 1)[1].split("#")[0]
    s, h, p = _okey_parts(origin)
    k = f"{s}://{h}:{p}"
    ran = sorted(ctx.ran.get(k, set()) & set(HTTP_ACTIONS))
    if not ran:
        return "M3", {"rule": "M3_header", "origin": k, "why": "khong action HTTP nao chay tren origin cua header"}
    return None


RULES = [rule_u2, rule_u3, rule_m3_tech, rule_m3_header]


def _endpoint_fact(item, ctx):
    if item["type"] == "endpoint":
        return ctx.gt.get(("endpoint", item["value"]))
    if item["type"] == "exposure":
        ep = ctx.gt[("exposure", item["value"])]["attributes"].get("endpoint")
        return ctx.gt.get(("endpoint", ep)) if ep else None
    return None


def label(item, ctx):
    """-> (nhan | None, [bang chung tung luat]). Luat 'khong_quyet_duoc' KHONG gan nhan."""
    trail = []
    for r in RULES:
        res = r(item, ctx)
        if res is None:
            continue
        lab, ev = res
        trail.append(ev)
        if lab != UNDECIDED:
            return lab, trail
    return None, trail


# ---------------------------------------------------------------- xuat CSV nguoi phan (mu: khong cot trung/truot)
def review_row(v, item, ctx):
    f = ctx.gt[(item["type"], item["value"])]
    a = f["attributes"]
    ep = _endpoint_fact(item, ctx)
    ea = ep["attributes"] if ep else {}
    origin = ea.get("origin") or a.get("origin") or (item["value"].split(":", 1)[1].split("#")[0]
                                                      if "#header:" in item["value"] else "")
    host = urlsplit(origin).hostname or "" if origin else ""
    return {"variant": v, "fact_type": item["type"], "value": item["value"], "origin": origin,
            "route": ea.get("route", ""), "sample_path": ea.get("sample_path", ""), "app": ea.get("app", ""),
            "gt_status": ea.get("status", (a.get("evidence") or {}).get("status", "")), "gt_detail": ea.get("detail", ""),
            "rule": a.get("rule", ""), "header": item["value"].split("#header:")[1] if "#header:" in item["value"] else "",
            "via_backend": ea.get("via_backend", ""), "host_waf": host in ctx.waf_hosts,
            "has_path_param": "{" in ea.get("route", ""), "tech_services": " ".join(a.get("services") or []),
            "tech_roles": " ".join(a.get("roles") or []), "endpoint_of_exposure": a.get("endpoint", "")}


def blind_mix(review, decoys, salt="p4-round0-blind"):
    """Tron muc can phan voi muc moi (cung loai, cung bien the, ti le 1:1, chon tat dinh), id mo, thu tu theo sha256.
    -> (hang CSV, khoa) ; khoa (id -> nguon) luu RIENG, khong dua cho nguoi phan."""
    rows, key = [], {}
    for src, lst in (("review", review), ("decoy", decoys)):
        for r in lst:
            rid = hashlib.sha256(f"{salt}|{r['variant']}|{r['fact_type']}|{r['value']}".encode()).hexdigest()[:12]
            rows.append(dict(r, review_id=rid))
            key[rid] = src
    rows.sort(key=lambda r: r["review_id"])
    return rows, key


def write_csv(path, rows):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in CSV_FIELDS})


def main(diag_path=os.path.join(EXP, "diag", "diag_ceiling.json")):
    import p4_diag as D
    from reconf.lib import score as SC
    dg = json.load(open(diag_path, encoding="utf-8"))
    out = {"source": os.path.relpath(diag_path, ROOT).replace(os.sep, "/"), "rules": __doc__, "variants": {}}
    review, decoys = [], []
    for v in sorted(dg["variants"]):
        items = [x for x in dg["variants"][v]["items"]
                 if x["label"] == "unclassified" or x["evidence"].get("was_unclassified")]
        if not items:
            continue
        d = D.load(v)
        ctx = Ctx(d)
        _, hits, _ = SC.recall(d["gt"], d["fdict"])
        res = []
        for it in items:
            lab, trail = label(it, ctx)
            res.append({"type": it["type"], "value": it["value"], "label": lab, "trail": trail,
                        "cause_lib": it["evidence"].get("cause_lib")})
            if lab is None:
                review.append(review_row(v, it, ctx))
        out["variants"][v] = res
        need = Counter(r["fact_type"] for r in review if r["variant"] == v)
        for t, n in sorted(need.items()):              # moi: cung loai, cung bien the, chon tat dinh theo sha256
            found = sorted((gv for gv in hits[t]), key=lambda x: hashlib.sha256(x.encode()).hexdigest())[:n]
            decoys += [review_row(v, {"type": t, "value": gv}, ctx) for gv in found]
    rows, key = blind_mix(review, decoys)
    write_csv(os.path.join(EXP, "diag", "needs_human_review.csv"), rows)
    json.dump({"note": "KHOA - KHONG dua cho nguoi phan; review = muc can phan, decoy = muc moi de giu mu",
               "key": key}, open(os.path.join(EXP, "diag", "needs_human_review_key.json"), "w", encoding="utf-8"),
              indent=1)
    tab = defaultdict(Counter)
    for v, res in out["variants"].items():
        for r in res:
            tab[r["type"]][r["label"] or "can_nguoi_phan"] += 1
    out["summary"] = {t: dict(c) for t, c in tab.items()}
    out["n_review"], out["n_decoy"] = len(review), len(decoys)
    json.dump(out, open(os.path.join(EXP, "diag", "labels_round0_rules.json"), "w", encoding="utf-8"), indent=1,
              ensure_ascii=False)
    return out


if __name__ == "__main__":
    r = main()
    print(json.dumps({"summary": r["summary"], "n_review": r["n_review"], "n_decoy": r["n_decoy"]}, indent=1))
    for v, res in r["variants"].items():
        for x in res:
            print(v, x["type"], x["value"][:70], "->", x["label"] or "NGUOI PHAN", [t.get("rule") for t in x["trail"]])
