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
  U_alpha = (1/K_eff) * sum_{|GT_k|>0} (TP_k - alpha*FP_k)/|GT_k|   (alpha = muc phat FP; co the < 0)
"""
from collections import Counter, defaultdict
from urllib.parse import urlsplit

from v2.gt.routes import normalize_route, pattern_regex

TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")
ALPHAS = (1, 2)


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
    """counts: {type: (|GT_k|, TP_k, FP_k, so fact attacker khop)} -> bang tung loai + macro/micro/U_alpha.
    Ham thuan (dung chung cho harness va test); khong chia cho 0 khi moi loai rong."""
    per, fp_empty = {}, {}
    for t in TYPES:
        tot, got, fp, matched = counts.get(t, (0, 0, 0, 0))
        n = matched + fp
        per[t] = {"total": tot, "found": got, "fp": fp, "n_facts": n,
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


def recall(gt, facts, alphas=ALPHAS):
    hits, by_type = match(gt, facts)
    counts = {}
    for t in TYPES:
        matched = {a for vs in hits[t].values() for a in vs}
        n = sum(1 for (ft, _) in facts if ft == t)
        counts[t] = (len(by_type[t]), sum(1 for v in by_type[t] if hits[t].get(v)), n - len(matched), len(matched))
    return summarize(counts, alphas), hits, by_type


def type_table_md(r):
    """Bang bao cao bat buoc: tung loai (|GT_k|, TP, FP, precision, recall) + macro (K_eff) + micro + U_alpha."""
    md = ["| loai | GT | TP | FP | precision | recall |", "|---|---|---|---|---|---|"]
    for t in TYPES:
        p = r["per_type"][t]
        md.append(f"| {t} | {p['total']} | {p['found']} | {p.get('fp', '-')} | {p.get('precision', '-')} | "
                  f"{p['recall'] if p['recall'] is not None else 'n/a (GT rong)'} |")
    md.append(f"\nmacro recall (K_eff = {r.get('K_eff')}) = {r['macro']}; micro recall = {r.get('micro', r['pooled'])}; "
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
