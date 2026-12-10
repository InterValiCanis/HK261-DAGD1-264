"""Chan doan EV4 theo tung muc tren 8 run thu vien SAN CO (khong chay lai) - P4 can thiep muc 3.

  3a recall theo loai fact (GT chinh)
  3b chi phi theo action: so lan goi, so muc tieu, don vi, fact moi, muc GT moi (dong gop bien theo thu tu chay);
     host gia/wildcard (ten attacker coi la host nhung khong co trong GT) + don vi tieu tren chung
  3d gan DUNG MOT nhan / muc GT bi truot theo range/catalog/gt/unreachable_taxonomy.yaml (danh muc dong, thu tu
     uu tien); khong gan duoc -> unclassified
  3e recall kha dat: (i) bo U1-U3 khoi mau so; (ii) bo them M4 (loi do)

Phia danh gia (DOC GT + log muc tieu) - khong anh huong chinh sach attacker.
    python scripts/p4_diag.py [--tag before|after]   -> exports/p4/diag/diag_<tag>.json + .md
"""
import json, os, re, sys
from collections import Counter, defaultdict
from urllib.parse import urlsplit

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from reconf.lib import library as L, resources as RS, score as SC, storage as ST  # noqa: E402
from reconf.lib.slot import slot_of  # noqa: E402
from v2.gt.routes import normalize_route, pattern_regex  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")
TAX = yaml.safe_load(open(os.path.join(ROOT, "range", "catalog", "gt", "unreachable_taxonomy.yaml"), encoding="utf-8"))
PREC = TAX["precedence"]
VARIANTS = [f"{t}-s{s}" for t in ("t01", "t02", "t03", "t04") for s in (1, 2)]
TYPES = SC.TYPES
DOWN_STATUS = {502, 503, 504}


def jl(p):
    return [json.loads(x) for x in open(p, encoding="utf-8") if x.strip()]


SRC = {}          # v -> thu muc sao luu {export/, build/} (--src), mac dinh exports/p4/<v> + build/<v>


def _row_dirs(v):
    """Thu muc export/build ghi trong variants.json (run o khe k) neu co."""
    p = os.path.join(EXP, "variants.json")
    rows = json.load(open(p, encoding="utf-8")) if os.path.exists(p) else []
    r = next((x for x in rows if f"{x['template']}-s{x['seed']}" == v), {})
    return r.get("export_dir"), r.get("build_dir")


def load(v):
    e, b = os.path.join(EXP, v), os.path.join(ROOT, "build", v)
    re_, rb = _row_dirs(v)
    if rb and os.path.isdir(os.path.join(ROOT, rb)):
        e, b = os.path.join(ROOT, re_), os.path.join(ROOT, rb)
    if v in SRC:
        e, b = os.path.join(SRC[v], "export"), os.path.join(SRC[v], "build")
    d = {"v": v, "gt": json.load(open(os.path.join(e, "gt.json"), encoding="utf-8")),
         "lr": json.load(open(os.path.join(e, "lib_result.json"), encoding="utf-8")),
         "log": jl(os.path.join(e, "lib_log.jsonl")),
         "facts": json.load(open(os.path.join(e, "attacker_facts.json"), encoding="utf-8")),
         "m": json.load(open(os.path.join(b, "resolved_manifest.json"), encoding="utf-8")), "build": b}
    d["attacker"] = slot_of(d["m"]).role_ip("attacker")       # IP attacker theo khe cua run
    d["zeek_present"] = os.path.isdir(os.path.join(b, "zeek", "logs")) and bool(os.listdir(os.path.join(b, "zeek", "logs")))
    d["fdict"] = {(f["type"], f["value"]): {"attrs": f["attrs"], "step": f["step"], "action": f["action"]}
                  for f in d["facts"]}
    return d


# ---------------------------------------------------------------- log muc tieu (proxy + Zeek) cua attacker
def proxy_records(d):
    """-> [(host, port|None, path, status, ts_str)] request cua attacker qua proxy."""
    app = d["m"]["proxy"]["app"]
    p = os.path.join(d["build"], "logs", "proxy", "access.log")
    try:
        lines = ST.read_lines(p)
    except FileNotFoundError:
        return []
    out = []
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if app == "nginx":
            if r.get("client") != d["attacker"]:
                continue
            out.append((r.get("host", "").split(":")[0].lower(), int(r["port"]) if r.get("port") else None,
                        r.get("uri", "/"), int(r.get("status", 0)), r.get("time")))
        elif app == "caddy":
            q = r.get("request") or {}
            if q.get("remote_ip") != d["attacker"]:
                continue
            out.append(((q.get("host") or "").split(":")[0].lower(), None, q.get("uri", "/"),
                        int(r.get("status", 0)), r.get("ts")))
        else:
            if r.get("ClientHost") != d["attacker"]:
                continue
            out.append(((r.get("RequestHost") or "").split(":")[0].lower(), None, r.get("RequestPath", "/"),
                        int(r.get("DownstreamStatus", 0)), r.get("StartUTC")))
    return out


def zeek_rows(d, name):
    try:
        lines = ST.read_lines(os.path.join(d["build"], "zeek", "logs", name))
    except FileNotFoundError:
        return []
    f = next((x for x in lines if x.startswith("#fields")), None)
    if not f:
        return []
    f = f.split("\t")[1:]
    return [dict(zip(f, x.split("\t"))) for x in lines if not x.startswith("#")]


# ---------------------------------------------------------------- wordlist
_WL = {}


def wordlist_paths(wid):
    if wid not in _WL:
        _WL[wid] = {normalize_route("/" + w.lstrip("/")) for w in RS.load_wordlist(wid)}
    return _WL[wid]


CD_IDS = ["cd_generic", "cd_api", "cd_admin", "cd_backup_config"]
TECH_IDS = sorted(set(RS.TECH_LIST.values()))
TECH_BY_N = {len(RS.load_wordlist(w)): w for w in TECH_IDS}


def lists_run_on(d):
    """origin -> set(wordlist id da gui toi origin) tu lib_log."""
    out = defaultdict(set)
    for e in d["log"]:
        if e["decision"] != "ok":
            continue
        if e["action"] in CD_IDS:
            out[e["target"]].add(e["action"])
        elif e["action"] == "cd_tech_specific":
            w = TECH_BY_N.get(e["c_max"] - L.CALIB)
            if w:
                out[e["target"]].add(w)
    return out


def crawl_cap(d):
    out = defaultdict(set)
    for e in d["log"]:
        if e["action"] in ("crawl_shallow", "crawl_deep", "js_link_extract") and e.get("cap_hit"):
            out[e["target"]].add(e["action"])
    return out


# ---------------------------------------------------------------- 3b
def action_costs(d, hits):
    first_gt = Counter()
    for t in TYPES:
        for gv, avs in hits[t].items():
            src = min((d["fdict"][(t, a)] for a in avs if (t, a) in d["fdict"]), key=lambda x: x["step"], default=None)
            if src:
                first_gt[src["action"]] += 1
    rows = {}
    for a in L.ORDER:
        es = [e for e in d["log"] if e["action"] == a and e["decision"] == "ok"]
        if not es:
            rows[a] = {"n": 0, "targets": 0, "units": 0, "new_facts": 0, "new_gt": 0}
            continue
        rows[a] = {"n": len(es), "targets": len({str(e["target"]) for e in es}),
                   "units": sum(e["actual"] for e in es), "new_facts": sum(len(e["new_facts"]) for e in es),
                   "new_gt": first_gt.get(a, 0),
                   "env_fault": sum(1 for e in es if e.get("target_down"))}
    return rows


def _host_of(target):
    t = str(target)
    if "://" in t:
        return (urlsplit(t).hostname or "").lower()
    return t.split(":")[0].lower()


def fake_hosts(d):
    """Ten attacker coi la host (co origin/muc tieu) nhung KHONG thuoc GT domain_dns: wildcard / ban ghi cu."""
    gt_names = {f["value"] for f in d["gt"]["facts"] if f["type"] == "domain_dns"}
    m = d["m"]
    wc = m["dns"].get("wildcard")
    names = {}
    for f in d["facts"]:
        if f["type"] == "domain_dns" and f["value"] not in gt_names:
            names[f["value"]] = {"found_by": f["action"]}
    units = Counter()
    for e in d["log"]:
        h = _host_of(e["target"])
        if h in names:
            units[h] += e["actual"]
    pd = {r["name"]: r for r in (m.get("pdns") or {}).get("records", [])} if isinstance(m.get("pdns"), dict) else {}
    for n, x in names.items():
        x["units"] = units.get(n, 0)
        x["kind"] = ("pdns_stale" if n in pd and pd[n].get("stale") else
                     "wildcard" if wc else "khong_trong_GT")
    return {"wildcard_dns": bool(wc), "n": len(names), "units_total": sum(units.values()),
            "by_found_by": dict(Counter(x["found_by"] for x in names.values())),
            "dns_brute_wildcard": sum(1 for x in names.values() if x["found_by"].startswith("dns_brute") and wc),
            "names": names}


# ---------------------------------------------------------------- M4: cua so muc tieu sap
def juice_origins(d):
    out = set()
    for f in d["gt"]["facts"]:
        if f["type"] == "endpoint" and f["attributes"].get("app") == "juice-shop":
            out.add(f["attributes"]["origin"])
    return out


def down_evidence(d):
    """(host, path_norm) -> Counter(status) cho request attacker; + so ket noi that bai toi app truc tiep."""
    req = defaultdict(Counter)
    for host, port, uri, st, ts in proxy_records(d):
        req[(host, normalize_route(uri.split("?")[0]))][st] += 1
    direct = defaultdict(Counter)
    for r in zeek_rows(d, "http.log"):
        if r.get("id.orig_h") == d["attacker"]:
            h = r.get("host", "-")
            h = r["id.resp_h"] if h == "-" else h.split(":")[0].lower()
            direct[(h, int(r["id.resp_p"]), normalize_route(r.get("uri", "/").split("?")[0]))][r.get("status_code")] += 1
    fails = Counter()
    for r in zeek_rows(d, "conn.log"):
        if r.get("id.orig_h") == d["attacker"] and r.get("conn_state") in ("S0", "REJ", "RSTOS0", "SH"):
            fails[(r["id.resp_h"], int(r["id.resp_p"]))] += 1
    return req, direct, fails


# ---------------------------------------------------------------- 3d
def label_items(d, hits):
    gt = d["gt"]
    by_type = defaultdict(dict)
    for f in gt["facts"]:
        by_type[f["type"]][f["value"]] = f
    lr_items = {(t, x["value"]): x["cause"] for t, v in d["lr"]["unreachable_main"].items() for x in v["items"]}
    runs = lists_run_on(d)
    caps = crawl_cap(d)
    jo = juice_origins(d)
    restarts = sum((d.get("restarts") or {}).values())
    req, direct, fails = down_evidence(d)
    waf_hosts = {h["vhosts"][0]["fqdn"] for h in d["m"]["hosts"] if h.get("waf")} if d["m"].get("hosts") else set()
    host_ip = {}
    for h in d["m"]["hosts"]:
        for x in (h.get("dns") or []):
            host_ip[x["fqdn"]] = h["ip"]
    out = []
    ep_label = {}

    def ep_label_of(f, cause):
        a = f["attributes"]
        o = a["origin"]
        sp = urlsplit(o)
        host, port = (sp.hostname or "").lower(), sp.port
        path = normalize_route(a.get("sample_path") or a["route"])
        rx = pattern_regex(a["route"])
        ev = {"cause_lib": cause, "origin": o, "route": a["route"], "app": a.get("app")}
        # U1: chi khi muc la absent/soft404 voi nguoi la - GT chinh chi gom nhan 'exists' cua oracle khong dang nhap
        ev["u1_check"] = {"oracle_label": a.get("label"), "status": a.get("status"), "fails_U1": a.get("label") == "exists"}
        if "{" in a["route"]:
            ev["u3_candidate"] = True       # can than phan hoi cong khai de chung minh; khong co -> khong gan U3
        st = Counter()
        for (h, pth), c in req.items():
            if h == host and rx.match(pth):
                st.update(c)
        dst = Counter()
        for (h, p, pth), c in direct.items():
            if p == port and (h == host or h == a.get("ip")) and rx.match(pth):
                dst.update(c)
        ev["attacker_status"] = dict(st) or None
        ev["attacker_status_direct"] = {str(k): v for k, v in dst.items()} or None
        in_lists = [w for w in CD_IDS + TECH_IDS if path in wordlist_paths(w)]
        ran = runs.get(o, set())
        ev["in_wordlists"], ev["lists_run_on_origin"] = in_lists, sorted(ran)
        # M4: app chu muc sap trong khi action hoi muc
        if o in jo and restarts:
            all_down = st and set(st) <= DOWN_STATUS
            asked_none = (cause in ("da_hoi_nhung_nhan_error",) or
                          (not st and not dst and set(in_lists) & ran))
            ip = host_ip.get(host) or (host if re.match(r"^\d+\.", host) else None)
            if all_down or (asked_none and (fails.get((ip, port)) if ip else True)) or \
                    cause == "origin_khong_song_khi_probe_goc":
                ev["m4"] = {"proxy_status": dict(st), "conn_fail_to_origin": fails.get((ip, port)) if ip else None,
                            "restarts": restarts}
                return "M4", ev
        # U2: moi request hop le cua attacker toi muc bi WAF/rate limit chan
        if st and all(s == 429 or (s == 403 and host in waf_hosts) for s in st) and cause.endswith("blocked"):
            return "U2", ev
        if cause == "da_hoi_nhung_nhan_blocked":
            ev["u2_note"] = "attacker nhan blocked nhung log muc tieu co status khac 429/403-WAF"
            if st and all(s in (429, 403) for s in st):
                return "U2", ev
        # (U1 khong thoa cho GT chinh; U3 can bang chung than phan hoi -> khong gan)
        # M3
        if cause in ("origin_chua_tung_duoc_probe", "origin_khong_song_khi_probe_goc"):
            return "M3", ev
        if in_lists and not (set(in_lists) & ran):
            ev["m3"] = "duong dan co trong wordlist nhung action tuong ung khong chay tren origin"
            return "M3", ev
        if cause == "duong_dan_khong_co_trong_wordlist_link_js_spec":
            if not in_lists and caps.get(o):
                ev["m2"] = sorted(caps[o])
                return "M2", ev
            if not in_lists:
                return "M1", ev
        return None, ev

    for t in TYPES:
        for v, f in sorted(by_type[t].items()):
            if hits[t].get(v):
                continue
            cause = lr_items.get((t, v), "khong_ro")
            lab, ev = None, {"cause_lib": cause}
            if t == "endpoint":
                lab, ev = ep_label_of(f, cause)
                ep_label[v] = lab
            elif t == "domain_dns":
                lab = "M1" if cause == "ten_khong_co_trong_CT_pDNS_wordlist_vhost" else None
            elif t == "ip":
                lab = "M3" if cause == "khong_ten_nao_phan_giai_toi_IP" else None
            elif t == "service":
                lab = "M3" if cause == "cong_khong_nam_trong_tap_quet" else None
            elif t == "technology":
                lab = None                 # khong co chu ky nhan dien: khong thuoc nhan nao -> unclassified
            out.append({"type": t, "value": v, "label": lab or "unclassified", "evidence": ev})
    # exposure: ke thua nhan cua endpoint chua tim thay; con lai theo nguyen nhan
    for x in out:
        if x["type"] != "exposure":
            continue
        f = by_type["exposure"][x["value"]]
        ep = f["attributes"].get("endpoint")
        c = x["evidence"]["cause_lib"]
        if c == "endpoint_chua_tim_thay" and ep in ep_label and ep_label[ep]:
            x["label"] = ep_label[ep]
            x["evidence"]["inherited_from"] = ep
        elif c == "header_chua_quan_sat":
            o = None
            for g in by_type["endpoint"].values():
                if g["value"] == ep:
                    o = g["attributes"]["origin"]
            x["label"] = "unclassified"
    return out


def apply_rules(d, labels):
    """Muc 'unclassified' -> luat may kiem duoc (scripts/p4_label_rules.py); khong quyet duoc -> giu unclassified
    (xuat needs_human_review.csv). Danh dau was_unclassified de truy vet."""
    import p4_label_rules as LR
    ctx = None
    for x in labels:
        if x["label"] != "unclassified":
            continue
        ctx = ctx or LR.Ctx(d)
        lab, trail = LR.label(x, ctx)
        x["evidence"]["was_unclassified"] = True
        x["evidence"]["rule_trail"] = trail
        if lab:
            x["label"] = lab


def recall_adj(gt, hits, labels, drop, fdict=None):
    """Recall kha dat: bo muc nhan `drop` khoi mau so. Co fdict -> them U_alpha/FP, muc bi bo la TRUNG TINH
    (fact attacker khop chung khong la FP)."""
    per = {}
    dropped = {(x["type"], x["value"]) for x in labels if x["label"] in drop}
    for t in TYPES:
        vals = [f["value"] for f in gt["facts"] if f["type"] == t and (t, f["value"]) not in dropped]
        got = sum(1 for v in vals if hits[t].get(v))
        per[t] = {"found": got, "total": len(vals), "recall": round(got / len(vals), 4) if vals else None}
    eff = [x for x in per.values() if x["total"]]                 # K_eff: loai GT rong khong vao mau so
    fo, to = sum(x["found"] for x in per.values()), sum(x["total"] for x in per.values())
    return {"per_type": per, "K_eff": len(eff),
            "macro": round(sum(x["found"] / x["total"] for x in eff) / len(eff), 4) if eff else None,
            "pooled": round(fo / to, 4) if to else None, "micro": round(fo / to, 4) if to else None,
            "dropped": len(dropped), **(_u_adj(gt, dropped, fdict) if fdict is not None else {})}


def _u_adj(gt, dropped, fdict):
    kept = [f for f in gt["facts"] if (f["type"], f["value"]) not in dropped]
    gone = [f for f in gt["facts"] if (f["type"], f["value"]) in dropped]
    r = SC.recall({**gt, "facts": kept}, fdict, neutral=gone)[0]
    return {"U": r["U"], "fp": {t: r["per_type"][t]["fp"] for t in TYPES},
            "neutral": {t: r["per_type"][t]["neutral"] for t in TYPES}}


def main(tag, only=None):
    vrows = {f"{v['template']}-s{v['seed']}": v for v in json.load(open(os.path.join(EXP, "variants.json"),
                                                                       encoding="utf-8"))}
    res = {"tag": tag, "taxonomy_sha256": ST.sha256_file(os.path.join(ROOT, "range", "catalog", "gt",
                                                                      "unreachable_taxonomy.yaml")),
           "variants": {}}
    md = [f"# Chan doan P4 ({tag})", ""]
    for v in (only or VARIANTS):
        d = load(v)
        d["restarts"] = vrows.get(v, {}).get("restarts") or {}
        summ, hits, _ = SC.recall(d["gt"], d["fdict"])
        # run cu luu macro = trung binh recall DA lam tron -> chenh <= 1e-4 la do lam tron
        assert abs(summ["macro"] - d["lr"]["recall_main"]["macro"]) <= 1e-4, (v, summ["macro"],
                                                                             d["lr"]["recall_main"]["macro"])
        labels = label_items(d, hits)
        apply_rules(d, labels)
        tab = defaultdict(Counter)
        for x in labels:
            tab[x["type"]][x["label"]] += 1
        r = {"recall_main": summ,
             "actions": action_costs(d, hits),
             "fake_hosts": fake_hosts(d),
             "labels_table": {t: dict(c) for t, c in tab.items()},
             "labels_total": dict(Counter(x["label"] for x in labels)),
             "recall_i_drop_U": recall_adj(d["gt"], hits, labels, {"U1", "U2", "U3"}, d["fdict"]),
             "recall_ii_drop_U_M4": recall_adj(d["gt"], hits, labels, {"U1", "U2", "U3", "M4"}, d["fdict"]),
             "u3_candidates": sum(1 for x in labels if x["evidence"].get("u3_candidate")),
             "restarts": d["restarts"],
             "C_lib_actual": d["lr"]["C_lib_actual"], "items": labels}
        res["variants"][v] = r
    os.makedirs(os.path.join(EXP, "diag"), exist_ok=True)
    ST.write_json_atomic(os.path.join(EXP, "diag", f"diag_{tag}.json"), res)
    ST.write_text_atomic(os.path.join(EXP, "diag", f"diag_{tag}.md"), render_md(res))
    return res


def render_md(res):
    V = list(res["variants"])
    md = [f"# Chan doan P4 ({res['tag']}) - taxonomy sha256 {res['taxonomy_sha256'][:16]}", ""]
    md += ["## 3a Recall theo loai (GT chinh)", "",
           "| bien the | " + " | ".join(TYPES) + " | macro | pooled |", "|---" * (len(TYPES) + 3) + "|"]
    for v in V:
        p = res["variants"][v]["recall_main"]
        md.append(f"| {v} | " + " | ".join(f"{p['per_type'][t]['found']}/{p['per_type'][t]['total']}" for t in TYPES)
                  + f" | {p['macro']} | {p['pooled']} |")
    md += ["", "### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha", ""]
    for v in V:
        md += [f"**{v}**", ""] + SC.type_table_md(res["variants"][v]["recall_main"]) + [""]
    md += ["", "## 3b Chi phi theo action (tong 8 bien the; n/muc tieu/don vi/fact moi/muc GT moi)", "",
           "| action | n | muc tieu | don vi | fact moi | GT moi | GT moi / 1k don vi |", "|---|---|---|---|---|---|---|"]
    agg = defaultdict(Counter)
    for v in V:
        for a, x in res["variants"][v]["actions"].items():
            agg[a].update({k: x.get(k, 0) for k in ("n", "targets", "units", "new_facts", "new_gt")})
    for a in L.ORDER:
        x = agg[a]
        eff = round(1000 * x["new_gt"] / x["units"], 2) if x["units"] else "-"
        md.append(f"| {a} | {x['n']} | {x['targets']} | {x['units']} | {x['new_facts']} | {x['new_gt']} | {eff} |")
    md += ["", "### Host gia / wildcard", "", "| bien the | wildcard DNS | so ten | tim boi | don vi tieu |",
           "|---|---|---|---|---|"]
    for v in V:
        f = res["variants"][v]["fake_hosts"]
        md.append(f"| {v} | {f['wildcard_dns']} | {f['n']} | {f['by_found_by']} | {f['units_total']} |")
    md += ["", "## 3d Nhan muc truot (bien the x nhan x loai)", ""]
    labs = TAX["precedence"] + ["unclassified"]
    md += ["| bien the | loai | " + " | ".join(labs) + " |", "|---" * (len(labs) + 2) + "|"]
    for v in V:
        for t, c in res["variants"][v]["labels_table"].items():
            md.append(f"| {v} | {t} | " + " | ".join(str(c.get(l, 0)) for l in labs) + " |")
    md += ["", "## 3e Recall kha dat", "",
           "| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |",
           "|---|---|---|---|---|---|"]
    for v in V:
        r = res["variants"][v]
        md.append(f"| {v} | {r['recall_main']['macro']} | {r['recall_i_drop_U']['macro']} | "
                  f"{r['recall_ii_drop_U_M4']['macro']} | {r['labels_total'].get('M4', 0)} | {r['u3_candidates']} |")
    if len(V) == 1:                                   # canary: tung muc truot + bang chung
        md += ["", f"## 3d chi tiet {V[0]}: moi muc truot dung MOT nhan", "", "| loai | muc | nhan | bang chung |",
               "|---|---|---|---|"]
        for x in res["variants"][V[0]]["items"]:
            ev = json.dumps(x["evidence"], ensure_ascii=False, default=str)
            md.append(f"| {x['type']} | `{x['value']}` | {x['label']} | {ev[:300]} |")
        md += ["", "## 3b chi tiet theo action", "", "| action | n | muc tieu | don vi | fact moi | GT moi | env_fault |",
               "|---|---|---|---|---|---|---|"]
        for a, x in res["variants"][V[0]]["actions"].items():
            md.append(f"| {a} | {x.get('n')} | {x.get('targets')} | {x.get('units')} | {x.get('new_facts')} | "
                      f"{x.get('new_gt')} | {x.get('env_fault', 0)} |")
    return "\n".join(md) + "\n"


if __name__ == "__main__":
    tag = sys.argv[sys.argv.index("--tag") + 1] if "--tag" in sys.argv else "before"
    only = sys.argv[sys.argv.index("--only") + 1].split(",") if "--only" in sys.argv else None
    if "--src" in sys.argv:                           # vd. --src exports/p4/diag/canary1_t01-s1 (cung --only 1 bien the)
        SRC[only[0]] = os.path.abspath(sys.argv[sys.argv.index("--src") + 1])
    r = main(tag, only)
    print(render_md(r))
