"""Bo cham (phia danh gia, CO doc GT): fact attacker (da qua reconf.classify) vs gt.json / gt_relaxed.json.

Khop:
  domain_dns / ip / service / technology : gia tri chinh tac bang nhau
  endpoint : cung origin (scheme://host:port) va normalize_route(path attacker) khop mau route GT (pattern_regex)
  exposure : cung quy tac + cung origin + route khop (version_disclosure header: gia tri bang nhau)
Recall theo loai = muc GT khop / |GT| (GT chinh: KHONG gom tang waf_protected); macro = trung binh cac loai co GT;
gop = tong khop / tong GT.
"""
from collections import Counter, defaultdict
from urllib.parse import urlsplit

from v2.gt.routes import normalize_route, pattern_regex

TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")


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


def recall(gt, facts):
    hits, by_type = match(gt, facts)
    per = {}
    for t in TYPES:
        tot = len(by_type[t])
        got = sum(1 for v in by_type[t] if hits[t].get(v))
        per[t] = {"found": got, "total": tot, "recall": round(got / tot, 4) if tot else None}
    rs = [x["recall"] for x in per.values() if x["recall"] is not None]
    found = sum(x["found"] for x in per.values())
    total = sum(x["total"] for x in per.values())
    return {"per_type": per, "macro": round(sum(rs) / len(rs), 4) if rs else None,
            "pooled": round(found / total, 4) if total else None}, hits, by_type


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
