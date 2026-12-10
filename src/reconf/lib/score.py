"""Bo cham (phia danh gia, CO doc GT): fact attacker (da qua reconf.classify) vs gt.json / gt_relaxed.json.

Khop:
  domain_dns / ip / service / technology : gia tri chinh tac bang nhau
  endpoint : cung origin (scheme://host:port) va normalize_route(path attacker) khop mau route GT (pattern_regex)
  exposure : cung quy tac + cung origin + route khop (version_disclosure header: gia tri bang nhau)
Chi so (GT chinh: KHONG gom tang waf_protected):
  TP_k = so muc GT loai k khop; FP_k = so fact attacker loai k KHONG khop muc GT nao (fact khop cung mot muc GT
  nhieu lan -- vd /a va /a/ -- khong la FP); precision_k = fact khop / fact attacker loai k.
  K_eff = so loai co |GT_k| > 0. Loai GT rong: KHONG vao mau so (recall = None, khong bao gio tu gan 1), FP cua no
  bao rieng (fp_empty_types).
  macro recall = (1/K_eff) * sum_{|GT_k|>0} TP_k/|GT_k|   (tinh tu gia tri chua lam tron)
  micro recall (= "pooled") = sum TP_k / sum |GT_k|
  U_alpha = (1/K_eff) * sum_{|GT_k|>0} (TP_k - alpha*FP_k)/|GT_k|   (alpha = 1 chinh, alpha = 2 do nhay; co the < 0)
Fact TRUNG TINH (khong TP, khong FP, khong vao n_facts/precision; dem rieng "neutral"):
  - fact attacker khop muc GT thuoc tang BI LOAI: waf_protected (gt["waf_protected"]) va muc truyen qua `neutral`
    (vd muc nhan U1-U3 khi bo khoi mau so) - va KHONG khop muc GT duoc tinh nao;
  - che do strict: moi fact relaxed_exists cua attacker (relaxed_facts) - bo qua hoan toan.
  - tang U1 (gt["u1"]: exists nhung khong phan biet duoc voi khong ton tai duoi tien to) nhu tang bi loai;
  - fact endpoint (va exposure cung origin + duong dan) KHONG khop muc GT duoc tinh nao va:
      static_asset : duong dan la file tinh theo phan mo rong (v2.gt.routes.STATIC_EXT; GT khong tinh file tinh);
      prefix       : nam DUOI tien to trong gt["indistinguishable_prefixes"] cua cung origin, cung status chu ky
                     (fact attacker khong luu than -> so status; than da duoc oracle so khi xac nhan tien to).
      verified_unlisted / alias_origin : xem origin_rule (bang dinh tuyen co dac quyen gt["routing"]; tap verified).
Hai che do (Q3, doi xung):
  strict  : GT = gt.json (chinh); fact = fact 'exists' cua attacker; relaxed_exists TRUNG TINH.
  relaxed : GT = gt_relaxed.json (chinh + tang relaxed); fact = fact 'exists' + relaxed_exists (deu duoc tinh).
"""
from collections import Counter, defaultdict
from urllib.parse import urlsplit

from v2.gt.routes import normalize_route, pattern_regex, is_static, alias_of

TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")
ALPHAS = (1, 2)
MODES = ("strict", "relaxed")


def _ep_index(gt_facts):
    idx = defaultdict(list)
    for f in gt_facts:
        if f["type"] == "endpoint":
            a = f["attributes"]
            idx[a["origin"]].append((pattern_regex(a["route"]), f["value"]))
    return idx


def match(gt, facts):
    """facts: {(type, value): {"attrs": ...}} cua attacker -> {gt_value: [attacker values]} theo loai."""
    gfacts = gt["facts"]
    by_type = defaultdict(dict)
    for f in gfacts:
        by_type[f["type"]][f["value"]] = f
    ep_idx = _ep_index(gfacts)
    ep_by_url = {f["value"]: f for f in gfacts if f["type"] == "endpoint"}
    exp_idx = defaultdict(list)
    for f in gfacts:
        if f["type"] == "exposure":
            a = f["attributes"]
            if "endpoint" in a and a["endpoint"] in ep_by_url:
                e = ep_by_url[a["endpoint"]]["attributes"]
                exp_idx[(a["rule"], e["origin"])].append((pattern_regex(e["route"]), f["value"]))
    hits = {t: defaultdict(list) for t in TYPES}
    for (t, v), info in facts.items():
        at = info.get("attrs") or {}
        if t in ("domain_dns", "ip", "service", "technology"):
            if v in by_type[t]:
                hits[t][v].append(v)
        elif t == "endpoint":
            route = normalize_route(at.get("path") or urlsplit(v).path or "/")
            for rx, gv in ep_idx.get(at.get("origin"), []):
                if rx.match(route):
                    hits[t][gv].append(v)
        elif t == "exposure":
            if v in by_type["exposure"]:
                hits[t][v].append(v)
                continue
            route = normalize_route(at.get("path") or "/")
            for rx, gv in exp_idx.get((at.get("rule"), at.get("origin")), []):
                if rx.match(route):
                    hits[t][gv].append(v)
    return hits, by_type


def summarize(counts, alphas=ALPHAS):
    """counts: {type: (|GT_k|, TP_k, FP_k, so fact attacker khop[, so fact trung tinh])} -> bang tung loai +
    macro/micro/U_alpha. Ham thuan (dung chung cho harness va test); khong chia cho 0 khi moi loai rong."""
    per, fp_empty = {}, {}
    for t in TYPES:
        c = tuple(counts.get(t, (0, 0, 0, 0)))
        tot, got, fp, matched = c[:4]
        neutral = c[4] if len(c) > 4 else 0
        n = matched + fp
        per[t] = {"total": tot, "found": got, "fp": fp, "n_facts": n, "neutral": neutral,
                  "precision": round(matched / n, 4) if n else None,
                  "recall": round(got / tot, 4) if tot else None}
        if not tot:
            fp_empty[t] = fp
    eff = [t for t in TYPES if per[t]["total"]]
    k = len(eff)
    found = sum(per[t]["found"] for t in TYPES)
    total = sum(per[t]["total"] for t in TYPES)
    macro = sum(per[t]["found"] / per[t]["total"] for t in eff) / k if k else None
    u = {str(a): (round(sum((per[t]["found"] - a * per[t]["fp"]) / per[t]["total"] for t in eff) / k, 4) if k else None)
         for a in alphas}
    return {"per_type": per, "K_eff": k, "macro": round(macro, 4) if macro is not None else None,
            "pooled": round(found / total, 4) if total else None, "micro": round(found / total, 4) if total else None,
            "fp_empty_types": fp_empty, "U": u}


def neutral_items(gt, extra=None):
    """Muc GT thuoc tang bi loai (khong vao mau so): waf_protected + U1 (gt["u1"]) + `extra` (danh sach fact GT)."""
    return (list(((gt.get("waf_protected") or {}).get("facts") or [])) + list(((gt.get("u1") or {}).get("facts") or []))
            + list(extra or []))


def neutral_rule(gt, t, info):
    """Quy tac trung tinh theo fact attacker (khong can muc GT): 'static_asset' / 'prefix' / None."""
    if t not in ("endpoint", "exposure"):
        return None
    a = info.get("attrs") or {}
    path = (a.get("path") or "/").split("?")[0]
    if path != "/" and is_static(path):
        return "static_asset"
    if t == "endpoint":
        for e in gt.get("indistinguishable_prefixes") or []:
            if e["origin"] != a.get("origin") or a.get("status") != e["sig"][1] or not path.startswith(e["prefix"]):
                continue
            if e.get("kind") == "sibling":                     # goc chuoi: moi duong dan bat dau bang goc
                return "sibling"
            if path != e["prefix"]:
                return "prefix"
    return None


def origin_rule(gt, t, info, verified=None, nitems=()):
    """Trung tinh theo ORIGIN (sau neutral_rule), chi cho endpoint/exposure:
      verified_unlisted : (origin, path) nam trong `verified` - duong dan CO THAT tu vi tri attacker, origin khai bao,
                          ngoai moi nguon liet ke co dac quyen (xac minh rieng sau run, cung bo phan loai Q1);
      alias_origin      : origin KHONG khai bao nhung bang dinh tuyen co dac quyen gt["routing"] chung minh cung backend
                          voi origin khai bao D (IP literal / vhost mac dinh nginx), VA cung duong dan tren D khop muc GT,
                          tang bi loai, quy tac trung tinh hoac `verified`. KHONG BAO GIO cong TP (tranh dem doi).
    Duong dan tren D khong co bang chung ton tai -> van la FP."""
    if t not in ("endpoint", "exposure"):
        return None
    a = info.get("attrs") or {}
    o, path = a.get("origin"), a.get("path") or "/"
    if verified and (o, path) in verified:
        return "verified_unlisted"
    rt = gt.get("routing")
    d = alias_of(rt, o) if rt and o else None
    if not d:
        return None
    alt = {"attrs": dict(a, origin=d)}
    probe = {(t, f"{d}{path}"): alt}
    if any(match(gt, probe)[0][t].values()) or (nitems and any(match({"facts": nitems}, probe)[0][t].values())):
        return "alias_origin"
    if neutral_rule(gt, t, alt) or (verified and (d, path) in verified):
        return "alias_origin"
    return None


def scored_facts(facts, relaxed_facts=None, mode="strict"):
    """Fact attacker duoc cham theo che do: strict -> chi 'exists'; relaxed -> 'exists' + relaxed_exists."""
    assert mode in MODES, mode
    if mode == "strict" or not relaxed_facts:
        return dict(facts)
    out = dict(relaxed_facts)
    out.update(facts)
    return out


def recall(gt, facts, alphas=ALPHAS, relaxed_facts=None, mode="strict", neutral=None, rules=True, verified=None):
    """gt: gt.json (strict) / gt_relaxed.json (relaxed). facts / relaxed_facts: {(type, value): {"attrs"}}.
    neutral: muc GT bi loai them (ngoai waf_protected). rules=False: tat quy tac trung tinh theo fact (file tinh /
    tien to / origin) - chi de tai hien so lieu cham truoc khi co quy tac. verified: tap (origin, path) verified_unlisted
    cua bien the (xem origin_rule). Tra (tom tat, hits, by_type)."""
    verified = set(map(tuple, verified or ()))
    fs = scored_facts(facts, relaxed_facts, mode)
    hits, by_type = match(gt, fs)
    nitems = neutral_items(gt, neutral)
    nhits = match({"facts": nitems}, fs)[0] if nitems else {t: {} for t in TYPES}
    by_rule = Counter()
    ep_rule = {}
    for (t, v), info in fs.items():
        if t == "endpoint" and rules:
            rr = neutral_rule(gt, t, info) or origin_rule(gt, t, info, verified, nitems)
            if rr:
                a = info.get("attrs") or {}
                ep_rule[(a.get("origin"), a.get("path"))] = rr
    counts = {}
    for t in TYPES:
        matched = {a for vs in hits[t].values() for a in vs}
        neu = {a for vs in nhits[t].values() for a in vs} - matched
        for (ft, v), info in fs.items():
            if not rules or ft != t or v in matched or v in neu:
                continue
            a = info.get("attrs") or {}
            rr = (neutral_rule(gt, t, info) or (ep_rule.get((a.get("origin"), a.get("path"))) if t == "exposure" else None)
                  or origin_rule(gt, t, info, verified, nitems))
            if rr:
                neu.add(v)
                by_rule[f"{t}:{rr}"] += 1
        n = sum(1 for (ft, _) in fs if ft == t)
        counts[t] = (len(by_type[t]), sum(1 for v in by_type[t] if hits[t].get(v)), n - len(matched) - len(neu),
                     len(matched), len(neu))
    r = summarize(counts, alphas)
    r["mode"] = mode
    r["n_relaxed_facts"] = len(relaxed_facts or {})
    r["neutral_by_rule"] = dict(by_rule)
    return r, hits, by_type


def relaxed_found(rel_gt, main_gt, facts, relaxed_facts=None):
    """So muc tang relaxed (co trong gt_relaxed, khong trong gt chinh) tim duoc o che do relaxed."""
    main = {f["value"] for f in main_gt["facts"]}
    _, hits, by_type = recall(rel_gt, facts, relaxed_facts=relaxed_facts, mode="relaxed")
    tier = [v for t in TYPES for v in by_type[t] if v not in main]
    found = sorted(v for t in TYPES for v in by_type[t] if v not in main and hits[t].get(v))
    return {"tier_total": len(tier), "found": len(found), "items": found}


def type_table_md(r):
    """Bang bao cao bat buoc: tung loai (|GT_k|, TP, FP, precision, recall) + macro (K_eff) + micro + U_alpha."""
    md = ["| loai | GT | TP | FP | trung tinh | precision | recall |", "|---|---|---|---|---|---|---|"]
    for t in TYPES:
        p = r["per_type"][t]
        md.append(f"| {t} | {p['total']} | {p['found']} | {p.get('fp', '-')} | {p.get('neutral', 0)} | "
                  f"{p.get('precision', '-')} | {p['recall'] if p['recall'] is not None else 'n/a (GT rong)'} |")
    md.append(f"\n[{r.get('mode', 'strict')}] macro recall (K_eff = {r.get('K_eff')}) = {r['macro']}; micro recall = {r.get('micro', r['pooled'])}; "
              + "; ".join(f"U_a={a}: {v}" for a, v in (r.get("U") or {}).items()))
    if r.get("fp_empty_types"):
        md.append("FP tren loai GT rong (khong vao mau so): "
                  + ", ".join(f"{t}={n}" for t, n in r["fp_empty_types"].items()))
    return md


def unreachable(gt, facts, state):
    """Muc GT khong action nao toi duoc + nguyen nhan (chan doan tu trang thai attacker)."""
    _, hits, by_type = recall(gt, facts)
    seen_by_origin = defaultdict(dict)
    for (o, pth), lab in state.seen.items():
        seen_by_origin[o][normalize_route(pth)] = lab
    out = defaultdict(list)
    for t in TYPES:
        for v, f in sorted(by_type[t].items()):
            if hits[t].get(v):
                continue
            a = f["attributes"]
            cause = "khong_nguon_nao_sinh_ra"
            if t == "domain_dns":
                n = state.names.get(v)
                cause = ("chi_qua_wildcard" if n and n["wildcard"] else "ten_khong_co_trong_CT_pDNS_wordlist_vhost")
            elif t == "ip":
                cause = "khong_ten_nao_phan_giai_toi_IP"
            elif t == "service":
                ip, rest = v.split(":", 1)
                port = int(rest.split("/")[0])
                st = state.ports.get(ip, {}).get(port)
                cause = ("cong_khong_nam_trong_tap_quet" if st is None else f"cong_{st}" if st != "open"
                         else "cong_mo_nhung_khong_xac_dinh_giao_thuc")
            elif t == "technology":
                cause = "khong_chu_ky_nhan_dien"
            elif t == "endpoint":
                o = a["origin"]
                if o not in state.origins:
                    cause = "origin_chua_tung_duoc_probe"
                elif not state.origins[o].get("live"):
                    cause = "origin_khong_song_khi_probe_goc"
                else:
                    rx = pattern_regex(a["route"])
                    labs = [lab for r, lab in seen_by_origin.get(o, {}).items() if rx.match(r)]
                    cause = (f"da_hoi_nhung_nhan_{Counter(labs).most_common(1)[0][0]}" if labs
                             else "duong_dan_khong_co_trong_wordlist_link_js_spec")
            elif t == "exposure":
                ep = a.get("endpoint")
                ep_hit = ep and hits["endpoint"].get(ep)
                cause = ("heuristic_exposure_khong_nhan" if ep_hit else
                         "endpoint_chua_tim_thay" if ep else "header_chua_quan_sat")
            out[t].append({"value": v, "cause": cause})
    return {t: {"n": len(v), "by_cause": dict(Counter(x["cause"] for x in v)), "items": v} for t, v in out.items()}
