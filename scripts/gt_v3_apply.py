"""GT v3 — áp nhật ký đặc tả A–E (SV duyệt 11/12 ~21:08) lên kết quả dựng GT (gt_v3.json + audit.jsonl), OFFLINE.

  A  Grafana: route UI (S, pkg/api/api.go) có middleware xác thực -> auth_only (ẩn danh tắt); Location oracle chỉ kiểm chéo.
  B  Exposure theo route_tag manifest A' CHỈ khi route có nguồn riêng (src); không nguồn -> "chưa áp dụng được".
  C  metrics_unauth: route metrics (tag có nguồn) ở GT chính -> exposure (không cần thân).
  D  version_disclosure theo header: bảng range/catalog/gt/v3_header_defaults.yaml (emitter + proxy/WAF).
  E  MinIO console (không có log máy chủ) -> trung tính, ghi lý do.

    python scripts/gt_v3_apply.py exports/gt_v3/<machine> [...]   # mọi <variant>/runK -> gt_v3_final.json + apply_report.json
"""
import hashlib
import json
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "range", "gen")]
from v2 import generate as gen  # noqa: E402
from v2.gt import routes as R, build as B  # noqa: E402

GT_DIR = os.path.join(ROOT, "range", "catalog", "gt")
EXPRESS = ("juice-shop", "ghost")
UNDETERMINED_WARN = 0.10
GRAFANA_UI = re.compile(r"^grafana (pkg/api/api\.go:\d+)")
CONSOLE_REASON = "minio console: khong co log may chu -> trung tinh (quyet dinh 21c muc 2, nhat ky E)"


def _sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


def load_inputs():
    src = json.load(open(os.path.join(GT_DIR, "v3_sources.json"), encoding="utf-8"))
    hdr = yaml.safe_load(open(os.path.join(GT_DIR, "v3_header_defaults.yaml"), encoding="utf-8"))
    return src, hdr, R.load_exposure_rules()


def load_gitea():
    """Nguon route Gitea (chi held-out) -> {mau nhu trong audit: muc}; khong nam trong load_inputs de dev khong doi."""
    d = json.load(open(os.path.join(GT_DIR, "heldout", "v3_sources.json"), encoding="utf-8"))
    return {it["pattern"].replace("{tail}", "**"): it for it in d["apps"]["gitea"]}


# ---------------------------------------------------------------- A, E: phân tầng lại
def retier(audit, m, src):
    """-> (audit mới, báo cáo A). Chỉ đổi tier/reason; giữ bằng chứng gốc trong 'tier_v3_raw'."""
    gref = {it["ref"]: it for it in src["apps"].get("grafana", [])}
    anon = {h["role"]: bool((h.get("options") or {}).get("anonymous_viewer")) for h in m["hosts"]}
    omap = {R.origin_key(o): o for o in R.origins(m)}
    gitea = load_gitea() if any(r["app"] == "gitea" for r in audit) else {}
    grep = {"rows": 0, "agree": 0, "mismatch": [], "changed": 0}
    rep = {"rows": 0, "agree": 0, "mismatch": [], "anonymous_skipped": [], "changed": 0}
    out = []
    for r in audit:
        r = dict(r)
        o = omap.get(r["origin"]) or {}
        mo = GRAFANA_UI.match(r.get("ref") or "")
        if r["app"] == "grafana" and mo and r["tier"] != "not_endpoint":
            it = gref.get(mo.group(1)) or {}
            auth = it.get("auth") or []
            st, loc = r.get("oracle_status"), r.get("oracle_location") or ""
            seen_auth = st in (401, 403) or (st is not None and 300 <= st < 400 and "/login" in loc)
            rep["rows"] += 1
            if anon.get(o.get("role")):
                rep["anonymous_skipped"].append(r["path"])
            else:
                if bool(auth) == seen_auth:
                    rep["agree"] += 1
                else:
                    rep["mismatch"].append({"path": r["path"], "auth_mw": auth, "oracle_status": st,
                                            "oracle_location": loc or None, "ref": mo.group(1)})
                if auth and r["tier"] != "auth_only":
                    r["tier_v3_raw"] = [r["tier"], r["reason"]]
                    r["tier"], r["reason"] = "auth_only", f"grafana middleware {'+'.join(auth)} ({mo.group(1)})"
                    rep["changed"] += 1
        if r["app"] == "gitea" and r["tier"] != "not_endpoint":      # luat A ap cho Gitea (nhat ky 16/12): middleware trong ma nguon
            auth = (gitea.get(r["pattern"]) or {}).get("auth") or []
            st, loc = r.get("oracle_status"), r.get("oracle_location") or ""
            seen_auth = st in (401, 403) or (st is not None and 300 <= st < 400 and "/user/login" in loc)
            grep["rows"] += 1
            if bool(auth) == seen_auth:
                grep["agree"] += 1
            else:
                grep["mismatch"].append({"path": r["path"], "auth_mw": auth, "oracle_status": st, "ref": r["ref"]})
            if auth and r["tier"] != "auth_only":
                r["tier_v3_raw"] = [r["tier"], r["reason"]]
                r["tier"], r["reason"] = "auth_only", f"gitea middleware {'+'.join(auth)} ({r['ref']})"
                grep["changed"] += 1
        if r["app"] == "minio" and o.get("port_name") == "console" and r["tier"] == "undetermined":
            r["tier_v3_raw"] = [r["tier"], r["reason"]]
            r["tier"], r["reason"] = "neutral", CONSOLE_REASON
        out.append(r)
    if gitea:
        rep["gitea"] = grep
    rep["agree_rate"] = round(rep["agree"] / max(1, rep["rows"] - len(rep["anonymous_skipped"])), 4)
    return out, rep


# ---------------------------------------------------------------- B, C: exposure theo route_tag
def route_tags(m, cat):
    """(origin, route chuẩn hoá) -> {tags, src (nguồn riêng của route hoặc None)}."""
    own = {}
    for app in {o["app"] for o in R.origins(m)}:
        try:
            man = R.load_app_manifest(app)
        except (FileNotFoundError, OSError):
            continue
        for r in man.get("routes", []):
            if r.get("tags"):
                own[(app, R.normalize_route(r["path"]))] = r.get("src")
    out = {}
    for c in R.candidates(m, image_of={a: v.get("image") for a, v in cat["apps"].items()}):
        if c.get("tags"):
            k = (c["origin"], R.normalize_route(c["route"]))
            e = out.setdefault(k, {"tags": set(), "src": own.get((c["app"], R.normalize_route(c["route"])))})
            e["tags"].update(c["tags"])
    return out


def tag_exposures(endpoints, tags, rules):
    facts, skipped_nosrc, matched = {}, [], set()
    for (k, route), row in sorted(endpoints.items()):
        key = (k, R.normalize_route(row["path"]))
        t = tags.get(key) or tags.get((k, route))
        if not t:
            continue
        matched.add(key if key in tags else (k, route))
        url = B.endpoint_url(k, route)
        for tag in sorted(t["tags"]):
            if not t["src"]:
                skipped_nosrc.append(f"{tag}:{url}")          # B: tag khong co nguon -> khong dung
                continue
            ev = {"tag_src": t["src"], "tier": "main"}
            if tag == "metrics_unauth":
                pass                                          # C: GT chinh (khong xac thuc) la du
            else:
                if row.get("oracle_status") not in rules[tag].get("verify", {}).get("status", [200]):
                    continue
                ev["status"] = row["oracle_status"]
                if tag == "dir_listing":
                    recs = (row.get("evidence") or {}).get("app_log") or []
                    if row["app"] not in EXPRESS or not any("serveindex" in str(x.get("name") or "").lower()
                                                            for x in (recs if isinstance(recs, list) else [recs])):
                        continue
                    ev["app_log"] = "serve-index trong chuoi layer"
            val = f"{tag}:{url}"
            facts[val] = {"type": "exposure", "value": val, "source": "gt_v3_exposure",
                          "attributes": {"rule": tag, "rule_id": rules[tag]["id"], "endpoint": url, "evidence": ev}}
    not_main = sorted(B.endpoint_url(k, r) for (k, r) in tags if (k, r) not in matched)
    return facts, sorted(skipped_nosrc), not_main


# ---------------------------------------------------------------- D: header theo bảng mặc định
def expected_headers(m, o, hdr):
    """Header CÓ phiên bản tới được attacker ở origin o -> {header: chuỗi giải thích}."""
    em, px = hdr["emitters"], hdr["proxies"]
    host = next((h for h in m["hosts"] if h["role"] == o["role"]), None)
    back = {}
    if o["via"] != "proxy-default" and host is not None:
        app = host["app"]
        for name, e in em.items():
            if e.get("versioned") is False:
                continue
            if name == "nginx":
                if app == "nginx" and (host.get("options") or {}).get("server_tokens", "on") == "on":
                    back[e["header"]] = f"backend nginx server_tokens on"
            elif app in e.get("apps", []):
                back[e["header"]] = f"backend {name} ({e['when']})"
    if o["via"] == "direct":
        return back
    if any(c["kind"] == "waf" and c.get("for") == o["role"] for c in m.get("sidecars", [])) and o["via"] == "proxy":
        back = {h: v + " qua waf" for h, v in back.items() if h in px["waf"]["passes_backend"]}
    p = m["proxy"]["app"]
    back = {h: v + f" qua {p}" for h, v in back.items() if h in px[p]["passes_backend"]}
    if p == "nginx" and (m["proxy"].get("options") or {}).get("server_tokens", "on") == "on":
        back["server"] = "proxy nginx server_tokens on"
    return back


def header_exposures(m, audit, hdr):
    seen = {r["origin"] for r in audit if r.get("oracle_status") is not None}
    facts = {}
    for o in R.origins(m):
        k = R.origin_key(o)
        if k not in seen:
            continue
        for h, why in sorted(expected_headers(m, o, hdr).items()):
            val = f"version_disclosure:{k}#header:{h}"
            facts[val] = {"type": "exposure", "value": val, "source": "gt_v3_exposure",
                          "attributes": {"rule": "version_disclosure", "rule_id": "e", "service": k,
                                         "evidence": {"header_default": why, "table": "v3_header_defaults.yaml"}}}
    return facts


# ---------------------------------------------------------------- lắp GT cuối
def finalize(gt, audit, m, cat, src, hdr, rules):
    audit2, rep_a = retier(audit, m, src)
    endpoints, neutral = {}, [r for r in gt["neutral"] if r["tier"] == "neutral_unmapped"]
    for r in audit2:
        if r["tier"] == "main":
            route = R.normalize_route(r["pattern"]) if "{" not in r["pattern"] else r["pattern"]
            endpoints.setdefault((r["origin"], route), r)
        elif r["tier"] != "not_endpoint":
            neutral.append({kk: r[kk] for kk in ("origin", "pattern", "tier", "reason", "source", "ref")})
    facts = [f for f in gt["facts"] if f["type"] not in ("endpoint", "exposure")]
    for (k, route), row in sorted(endpoints.items()):
        facts.append({"type": "endpoint", "value": B.endpoint_url(k, route), "source": "gt_v3_" + row["source"],
                      "attributes": {"origin": k, "route": route, "sample_path": R.mask_dates(row["path"]),
                                     "app": row["app"], "reason": row["reason"], "ref": row["ref"]}})
    tfacts, nosrc, not_main = tag_exposures(endpoints, route_tags(m, cat), rules)
    hfacts = header_exposures(m, audit2, hdr)
    exp = {**tfacts, **hfacts}
    facts += [exp[k] for k in sorted(exp)]
    per_app = {}
    for r in audit2:
        a = per_app.setdefault(r["app"], {"main": 0, "auth_only": 0, "waf_protected": 0, "not_endpoint": 0,
                                          "undetermined": 0, "neutral": 0})
        a[r["tier"]] += 1
    warn = {a: round(v["undetermined"] / max(1, sum(v.values())), 3) for a, v in per_app.items()
            if v["undetermined"] / max(1, sum(v.values())) > UNDETERMINED_WARN}
    out = dict(gt, facts=facts, neutral=sorted(neutral, key=lambda r: (r["origin"], str(r["pattern"]))),
               counts={t: sum(1 for f in facts if f["type"] == t) for t in B.FACT_TYPES},
               tiers_per_app=per_app, undetermined_over_10pct=warn, schema="range-v2/gt/3.1",
               spec=gt.get("spec", "") + " + Nhat ky A-E",
               exposure_status={"applied": sorted({f["attributes"]["rule"] for f in exp.values()}),
                                "tag_khong_nguon_chua_ap_dung": nosrc, "tagged_not_main_v3": not_main,
                                "header_table_sha256": _sha(open(os.path.join(GT_DIR, "v3_header_defaults.yaml"),
                                                                 "rb").read())},
               sources_sha256=_sha(open(os.path.join(GT_DIR, "v3_sources.json"), "rb").read()))
    return out, audit2, {"A_grafana": rep_a, "B_tag_khong_nguon": nosrc, "D_headers": sorted(hfacts)}


def final_key(gt):
    ep = sorted((f["attributes"]["origin"], f["attributes"]["route"]) for f in gt["facts"] if f["type"] == "endpoint")
    ne = sorted((r["origin"], str(r["pattern"]), r["tier"]) for r in gt["neutral"])
    ex = sorted(f["value"] for f in gt["facts"] if f["type"] == "exposure")
    return _sha(json.dumps([ep, ne, ex]))


def apply_run(run_dir, variant, cache={}):
    tid, seed = variant.split("-s")
    gt = json.load(open(os.path.join(run_dir, "gt_v3.json"), encoding="utf-8"))
    audit = [json.loads(x) for x in open(os.path.join(run_dir, "audit.jsonl"), encoding="utf-8")]
    if variant not in cache:
        cache[variant] = gen.resolve(tid, int(seed))
    m = cache[variant]
    if gen.manifest_hash(m) != gt["manifest_sha256"]:
        raise SystemExit(f"{run_dir}: manifest_sha256 lech (dung GT o commit khac?)")
    src, hdr, rules = load_inputs()
    fin, audit2, rep = finalize(gt, audit, m, gen.catalog(), src, hdr, rules)
    rep["final_key"] = final_key(fin)
    for name, obj in (("gt_v3_final.json", fin), ("apply_report.json", rep)):
        tmp = os.path.join(run_dir, name + ".tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, indent=1, sort_keys=True)
        os.replace(tmp, os.path.join(run_dir, name))
    return rep


def main(argv):
    for base in argv:
        for v in sorted(os.listdir(base)):
            vd = os.path.join(base, v)
            if not os.path.isdir(vd) or "-s" not in v:
                continue
            for rk in sorted(os.listdir(vd)):
                if os.path.exists(os.path.join(vd, rk, "gt_v3.json")):
                    rep = apply_run(os.path.join(vd, rk), v)
                    a = rep["A_grafana"]
                    print(json.dumps({"run": f"{v}/{rk}", "final_key": rep["final_key"][:12],
                                      "A_agree": f"{a['agree']}/{a['rows'] - len(a['anonymous_skipped'])}",
                                      "A_changed": a["changed"], "D": len(rep["D_headers"])}))


if __name__ == "__main__":
    main(sys.argv[1:])
