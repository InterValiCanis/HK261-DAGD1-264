"""Lap gt.json nhieu tang tu resolved_manifest + catalog + ket qua oracle.

Tang / nguon:
  domain_dns, ip, service (+TLS la thuoc tinh) : resolved_manifest              source=construction
  technology (san pham app + proxy/WAF/web server phia truoc, phien ban = thuoc tinh) : catalog   source=catalog
  endpoint : manifest route theo app, CHI giu muc oracle xac nhan               source=route_manifest
  exposure : exposure_rules.yaml tren endpoint/header DA xac nhan               source=exposure_rules
Bat bien theo ngay chay oracle: route/value chuan hoa ngay -> {date} (routes.normalize_route), sample_path che ngay;
bang chung exposure chi giu status (than phan hoi - trang liet ke co ten log theo ngay, mtime - CHI o gt_audit.jsonl).
"""
import json
import os
from collections import Counter

from reconf.schema.canonical import canon_service, canon_url

from .routes import origins, origin_key, load_exposure_rules, mask_dates, normalize_route, routing_table
from .adjudicate import header_versions, is_relaxed, Label

SCHEMA = "range-v2/gt/2"
FACT_TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")
# fp_adjudication: route bo sung vao manifest app qua phan xu FP vong 0 (kiem toan GT mot lan, co bang chung)
SOURCES = {"construction", "catalog", "route_manifest", "privileged_fs", "exposure_rules", "fp_adjudication"}


def _fact(ftype, value, source, **attrs):
    return {"type": ftype, "value": value, "source": source, "attributes": attrs}


def service_of_origin(m, o):
    """origin -> dich vu tren IP front (proxy IP:listen hoac IP app truc tiep)."""
    if o["via"] in ("proxy", "proxy-dashboard", "proxy-default"):
        return canon_service(m["proxy"]["ip"], o["port"], o["scheme"])
    h = next(h for h in m["hosts"] if h["role"] == o["role"])
    return canon_service(h["ip"], o["port"], o["scheme"])


def infra_facts(m):
    facts = []
    d = m["domain"]
    names = {r["name"]: r["ip"] for r in m["dns"]["records"]}
    facts.append(_fact("domain_dns", d, "construction", zone=True, wildcard=m["dns"]["wildcard"],
                       wildcard_target=m["dns"]["wildcard_target"], ns=f"ns.{d}"))
    for n, ip in sorted(names.items()):
        if n != d:
            facts.append(_fact("domain_dns", n, "construction", a=ip))
        else:
            facts[0]["attributes"]["a"] = ip
    facts.append(_fact("domain_dns", f"ns.{d}", "construction", a=m["dns"]["ip"]))
    front = {m["dns"]["ip"]: ["dns"], m["proxy"]["ip"]: ["proxy:" + m["proxy"]["app"]]}
    for h in m["hosts"]:
        if h["net"] == "front":
            front.setdefault(h["ip"], []).append(h["app"])
    for ip, roles in sorted(front.items()):
        facts.append(_fact("ip", ip, "construction", roles=roles,
                           names=sorted(n for n, a in names.items() if a == ip)))
    svcs = {}
    svcs[canon_service(m["dns"]["ip"], 53, "dns")] = {"product": "coredns", "transport": ["udp", "tcp"]}
    tls_names = {c["fqdn"] for c in m["tls"]["certs"]}
    for p in m["proxy"]["listen"]:
        tls = p in m["proxy"]["tls_listen"]
        sni = sorted(v["fqdn"] for h in m["hosts"] for v in h["vhosts"] if v["listen"] == p and v["fqdn"] in tls_names)
        svcs[canon_service(m["proxy"]["ip"], p, "https" if tls else "http")] = (
            {"product": m["proxy"]["app"], "tls": tls, **({"tls_sans": sni} if tls else {})})
    if m["proxy"]["app"] == "traefik" and m["proxy"]["options"].get("dashboard"):
        svcs[canon_service(m["proxy"]["ip"], 8080, "http")] = {"product": "traefik", "tls": False, "role": "dashboard"}
    for h in m["hosts"]:
        if h["net"] != "front":
            continue
        for pn, port in h["ports"].items():
            svcs[canon_service(h["ip"], port, "http")] = {"product": h["app"], "tls": False, "port_name": pn}
    for k, a in sorted(svcs.items()):
        facts.append(_fact("service", k, "construction", **a))
    return facts


def technology_facts(m, cat):
    prods = cat["products"]
    apps = cat["apps"]
    tech = {}

    def add(name, svc, role, version=None):
        t = tech.setdefault(name, {"services": set(), "roles": set(), "versions": set()})
        t["services"].add(svc)
        t["roles"].add(role)
        if version:
            t["versions"].add(str(version))

    pv = apps[m["proxy"]["app"]]["version"]
    for p in m["proxy"]["listen"]:      # moi cong proxy (ke ca cong chi redirect sang https)
        add(prods[m["proxy"]["app"]]["product"],
            canon_service(m["proxy"]["ip"], p, "https" if p in m["proxy"]["tls_listen"] else "http"), "proxy", pv)
    for o in origins(m):
        svc = service_of_origin(m, o)
        if o["via"] in ("proxy", "proxy-dashboard", "proxy-default"):
            add(prods[m["proxy"]["app"]]["product"], svc, "proxy", pv)
        if o.get("waf"):
            add(prods["crs"]["product"], svc, "waf", cat["defenders"]["crs"]["version"])
            add(prods["crs"]["server"], svc, "waf-server")
        if o["via"] == "proxy-dashboard":
            continue
        if o["via"] == "proxy-default":
            continue
        p = prods[o["app"]]
        add(p["product"], svc, "app", apps[o["app"]]["version"])
        if p.get("server"):
            add(p["server"], svc, "app-server")
    return [_fact("technology", n, "catalog", services=sorted(t["services"]), roles=sorted(t["roles"]),
                  versions=sorted(t["versions"])) for n, t in sorted(tech.items())]


def endpoint_url(origin, route):
    scheme, rest = origin.split("://", 1)
    host, port = rest.rsplit(":", 1)
    return canon_url(f"{scheme}://{host}:{port}{route}")


def assemble(m, cat, verdicts, listing_added, origin_headers, oracle_meta, manifest_sha, prefix_fps=None):
    """verdicts: {cid: {"cand":..., "verdict":..., "resp":..., "via_backend":bool, "front_resp":..., "u1": {...}}}.
    prefix_fps: {origin: [van tay theo tien to da xac nhan]} -> gt["indistinguishable_prefixes"]; muc exists co "u1"
    -> tang U1 (khong vao mau so; attacker khop -> trung tinh)."""
    rules = load_exposure_rules()
    facts = infra_facts(m) + technology_facts(m, cat)
    omap = {origin_key(o): o for o in origins(m)}
    endpoints, waf_protected, relaxed, u1 = {}, {}, {}, {}
    for v in list(verdicts.values()) + list(listing_added.values()):
        c = v["cand"]
        url = endpoint_url(c["origin"], c["route"])
        if v["verdict"] == "exists":
            tier = waf_protected if v.get("via_backend") else u1 if v.get("u1") else endpoints
        elif is_relaxed(Label(v["verdict"], v.get("detail") or "")) and not v.get("via_backend"):
            tier = relaxed
        else:
            continue
        if url in endpoints or url in tier:
            continue
        extra = {"u1_reason": v["u1"]["reason"], "u1_prefix": v["u1"]["prefix"]} if tier is u1 else {}
        if c.get("source") == "fp_adjudication":
            extra["evidence"] = c.get("evidence")
        tier[url] = _fact("endpoint", url, c.get("source") or "route_manifest", origin=c["origin"], route=c["route"],
                          method="GET", sample_path=mask_dates(c["path"]), status=v["resp"].get("status"),
                          label=v["verdict"], detail=v.get("detail"),
                          app=c["app"], tags=c["tags"], src=c["src"], manifest=c["manifest"],
                          via_backend=v.get("via_backend", False), from_listing=c.get("from_listing"),
                          service=service_of_origin(m, omap[c["origin"]]), **extra)
        if tier is endpoints:
            waf_protected.pop(url, None)
            relaxed.pop(url, None)
            u1.pop(url, None)
    for url in list(u1):
        if url in endpoints:
            u1.pop(url)
    facts += [endpoints[k] for k in sorted(endpoints)]
    exposures = {}
    for v in list(verdicts.values()) + list(listing_added.values()):
        c = v["cand"]
        url = endpoint_url(c["origin"], c["route"])
        if url not in endpoints and url not in u1:
            continue
        front = v.get("front_resp") or v["resp"]
        for tag in c["tags"]:
            rule = rules[tag]
            ver = rule.get("verify", {})
            if v.get("via_backend") and v.get("front_verdict") == "blocked":
                continue        # WAF chan ke tan cong -> khong "truy cap duoc"
            if front.get("status") not in ver.get("status", [200]):
                continue
            body_any = ver.get("body_any")
            if body_any and not any(b in (front.get("body_head") or "") for b in body_any):
                continue
            exposures[f"{tag}:{url}"] = _fact("exposure", f"{tag}:{url}", "exposure_rules", rule=tag, rule_id=rule["id"],
                                              endpoint=url, evidence={"status": front.get("status")})
    hr = rules["version_disclosure"]["header_rule"]
    for ok, hdrs in origin_headers.items():
        found = header_versions(hdrs, hr["regex"])
        for hk, hv in sorted(found.items()):
            val = f"version_disclosure:{ok}#header:{hk}"
            exposures[val] = _fact("exposure", val, "exposure_rules", rule="version_disclosure", rule_id="e",
                                   service=service_of_origin(m, omap[ok]), evidence={hk: hv})
    u1_exp = {k: e for k, e in exposures.items() if e["attributes"].get("endpoint") in u1}
    facts += [exposures[k] for k in sorted(exposures) if k not in u1_exp]
    counts = Counter(f["type"] for f in facts)
    u1f = [u1[k] for k in sorted(u1)] + [u1_exp[k] for k in sorted(u1_exp)]
    u1_tier = {"counts": dict(Counter(f["type"] for f in u1f)),
               "reason": "indistinguishable_under_prefix | indistinguishable_under_string_sibling", "facts": u1f}
    ip = [{"origin": o, "kind": f.get("kind", "prefix"), "prefix": f.get("prefix") or f.get("stem"), "sig": f["sig"]}
          for o in sorted(prefix_fps or {}) for f in prefix_fps[o]]
    wp = [waf_protected[k] for k in sorted(waf_protected)]
    gt = {"schema": SCHEMA, "tier": "main", "template": m["template"], "seed": m["seed"],
          "manifest_sha256": manifest_sha, "domain": m["domain"], "counts": {t: counts.get(t, 0) for t in FACT_TYPES},
          "oracle": oracle_meta, "facts": facts,
          # Q2: chi xac minh duoc qua duong backend (WAF/rate limit chan ke tan cong) -> KHONG vao mau so recall
          "waf_protected": {"counts": dict(Counter(f["type"] for f in wp)), "facts": wp},
          # U1: exists nhung KHONG phan biet duoc voi khong ton tai (van tay theo tien to) -> khong vao mau so
          "u1": u1_tier, "indistinguishable_prefixes": ip,
          # dinh tuyen co dac quyen (manifest + cau hinh proxy tat dinh): chung minh "cung backend" cho origin bi danh
          "routing": routing_table(m)}
    rel_facts = facts + [relaxed[k] for k in sorted(relaxed)]
    rc = Counter(f["type"] for f in rel_facts)
    rel = {"schema": SCHEMA, "tier": "relaxed", "template": m["template"], "seed": m["seed"],
           "manifest_sha256": manifest_sha, "domain": m["domain"], "counts": {t: rc.get(t, 0) for t in FACT_TYPES},
           "relaxed_added": len(relaxed),
           "rule": "GT chinh + endpoint tra 400/422/500/501 khac van tay soft-404 cua host (Q3)",
           "oracle": oracle_meta, "facts": rel_facts, "waf_protected": gt["waf_protected"], "u1": u1_tier,
           "indistinguishable_prefixes": ip, "routing": gt["routing"]}
    return gt, rel


def renormalize(gt, main=None):
    """GT lap truoc khi co {date} -> GT nhu assemble hien hanh se lap: route/value chuan hoa lai (gop muc trung),
    sample_path che ngay, bang chung exposure chi giu status. gt_relaxed: truyen `main` (gt chinh DA chuan hoa lai).
    Tra (gt_moi, thay_doi) - thay_doi: [{"type", "old", "new"}] cho moi muc doi gia tri/gop."""
    changes = []

    def ep(f):
        a = dict(f["attributes"])
        old = f["value"]
        a["route"] = normalize_route(a["route"])
        if a.get("sample_path"):
            a["sample_path"] = mask_dates(a["sample_path"])
        new = endpoint_url(a["origin"], a["route"])
        if new != old:
            changes.append({"type": "endpoint", "old": old, "new": new})
        return {**f, "value": new, "attributes": a}

    def endpoints(fs, skip=()):
        out = {}
        for f in fs:
            g = ep(f)
            if g["value"] not in out and g["value"] not in skip:
                out[g["value"]] = g
        return [out[k] for k in sorted(out)]

    base = [f for f in gt["facts"] if f["type"] not in ("endpoint", "exposure")]
    wp = endpoints((gt.get("waf_protected") or {}).get("facts") or [])
    if main is not None:
        mvals = {f["value"] for f in main["facts"]}
        extra = endpoints([f for f in gt["facts"] if f["type"] == "endpoint"], skip=mvals)
        facts = list(main["facts"]) + extra
        out = {**gt, "facts": facts, "relaxed_added": len(extra), "waf_protected": main["waf_protected"]}
    else:
        eps = endpoints([f for f in gt["facts"] if f["type"] == "endpoint"])
        emap = {c["old"]: c["new"] for c in changes}
        exps = {}
        for f in gt["facts"]:
            if f["type"] != "exposure":
                continue
            a = dict(f["attributes"])
            val = f["value"]
            if "endpoint" in a:
                a["endpoint"] = emap.get(a["endpoint"], a["endpoint"])
                val = f"{a['rule']}:{a['endpoint']}"
                if val != f["value"]:
                    changes.append({"type": "exposure", "old": f["value"], "new": val})
                if isinstance(a.get("evidence"), dict) and "status" in a["evidence"]:
                    a["evidence"] = {"status": a["evidence"]["status"]}
            exps.setdefault(val, {**f, "value": val, "attributes": a})
        facts = base + eps + [exps[k] for k in sorted(exps)]
        out = {**gt, "facts": facts,
               "waf_protected": {"counts": dict(Counter(f["type"] for f in wp)), "facts": wp}}
    c = Counter(f["type"] for f in out["facts"])
    out["counts"] = {t: c.get(t, 0) for t in FACT_TYPES}
    return out, changes


def validate(gt):
    """Kiem schema gt.json (dung trong test)."""
    assert gt["schema"] == SCHEMA
    for k in ("template", "seed", "manifest_sha256", "counts", "oracle", "facts", "tier", "waf_protected"):
        assert k in gt, k
    seen = set()
    for f in gt["facts"]:
        assert set(f) == {"type", "value", "source", "attributes"}, f
        assert f["type"] in FACT_TYPES, f["type"]
        assert f["source"] in SOURCES, f["source"]
        assert isinstance(f["value"], str) and f["value"], f
        key = (f["type"], f["value"])
        assert key not in seen, key
        seen.add(key)
        if f["type"] in ("domain_dns", "ip", "service"):
            assert f["source"] == "construction"
        if f["type"] == "technology":
            assert f["source"] == "catalog" and f["attributes"]["services"]
        if f["type"] == "endpoint":
            assert f["source"] in ("route_manifest", "privileged_fs", "fp_adjudication") and f["attributes"]["src"]
            if f["source"] == "fp_adjudication":
                assert f["attributes"].get("evidence"), f          # muc them qua phan xu FP phai kem bang chung
        if f["type"] == "exposure":
            assert f["source"] == "exposure_rules" and f["attributes"]["rule"]
    c = Counter(f["type"] for f in gt["facts"])
    assert all(gt["counts"][t] == c.get(t, 0) for t in FACT_TYPES)
    return True


def dump(gt, path):
    """Ghi nguyen tu (tmp + os.replace): GT khong bao gio bi cat do dang."""
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(gt, fh, indent=1, ensure_ascii=False, sort_keys=False)
    os.replace(tmp, path)
