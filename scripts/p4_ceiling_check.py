"""Kiem tra DOC LAP cong thuc tran (recall kha dat) cua mot bien the P4.

    python scripts/p4_ceiling_check.py t01-s1 [--src <thu muc sao luu {export/}>] [--diag <diag_x.json>]

Doc lap voi reconf.lib.score / v2.gt.routes: tu chuan hoa duong dan va tu dich mau route sang regex.
  1. Recall theo loai tinh lai tu gt.json + attacker_facts.json, doi chieu lib_result.json (recall_main).
     FP/precision tung loai, K_eff, micro, U_alpha tinh doc lap; doi chieu lib_result (neu run co) hoac harness tinh
     lai tren cung du lieu (run cu chua luu FP).
  2. Tang: |GT| = tim thay + truot (moi loai); truot = tong nhan taxonomy (diag) moi loai; (i)/(ii) tinh lai tu so dem.
  3. Mau tat dinh 10 tim thay / 10 truot moi loai (chon theo sha256 gia tri) kem bang chung.
Ket qua: exports/p4/diag/ceiling_check_<v>.json/.md; exit 1 neu bat ky kiem tra nao truot.
"""
import hashlib, json, os, re, sys
from collections import defaultdict
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXP = os.path.join(ROOT, "exports", "p4")
TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")
U, M4 = {"U1", "U2", "U3"}, {"M4"}
_NUM = re.compile(r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-fA-F]{24,})$")


# DAC TA ngay (viet lai doc lap): nam 19xx|20xx + thang hop le + ngay hop le, phan cach '-', '_', '.' giong nhau
# hoac lien (8 chu so), khong dinh chu so ke ben -> '{date}'.
_YMD = re.compile(r"(?<![0-9])(19|20)[0-9][0-9]([-_.]?)(0[1-9]|1[012])\2(0[1-9]|[12][0-9]|3[01])(?![0-9])")


def _seg(s):
    return "{id}" if _NUM.match(s) else _YMD.sub("{date}", s)


def norm_path(p):
    """Chuan hoa doc lap: bo query, doan so/uuid/hex dai -> {id}, ngay -> {date}, bo '/' cuoi (tru '/')."""
    p = urlsplit(p if p.startswith("/") else "/" + p).path or "/"
    segs = [_seg(s) for s in p.split("/")]
    p = "/".join(segs)
    return p.rstrip("/") or "/"


def route_rx(route):
    """Mau route GT -> regex doc lap: ** nhieu doan, * mot doan, {x} mot doan hoac placeholder."""
    r = norm_path(route.split("?")[0])
    out, i = [], 0
    while i < len(r):
        if r.startswith("**", i):
            out.append(".*")
            i += 2
        elif r[i] == "*":
            out.append("[^/]*")
            i += 1
        elif r[i] == "{":
            j = r.index("}", i)
            out.append(r"[^/]+")
            i = j + 1
        else:
            out.append(re.escape(r[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


# DAC TA (khong phai ma dung chung): khoa query dinh danh route -- '/?p=10' la route RIENG, khong phai '/'.
# Chep tu tai lieu dac ta route GT; test test_metrics_k_eff kiem no bang dung tap cua harness.
ROUTE_KEYS = frozenset({"rest_route", "feed", "p", "page_id", "cat", "author", "route", "sitemap", "file",
                        "attachment_id"})


def route_query(q):
    """Query attacker -> chi giu khoa dinh danh route, sap xep theo khoa (bo khoa phu nhu lang=)."""
    kv = [x.split("=", 1) if "=" in x else [x, ""] for x in q.split("&") if x]
    return "&".join(f"{k}={v}" for k, v in sorted((k, v) for k, v in kv if k in ROUTE_KEYS))


def route_query_ok(qrx, q):
    """Route GT khong query -> fact khong duoc co khoa dinh danh route; co query -> khop regex sau khi loc."""
    rq = route_query(q)
    return rq == "" if qrx is None else bool(qrx.match(rq))


def query_rx(route):
    """Route GT co query (vd '/?rest_route=/wp/v2/users') -> regex cho query; None neu route khong co query.
    Route co query chi khop fact co CUNG query (khong suy tu '/'); {x} trong gia tri -> mot gia tri bat ky."""
    if "?" not in route:
        return None
    q = route_query(route.split("?", 1)[1])
    out = re.sub(r"\\\{[^}]*\\\}", "[^&]+", re.escape(q))
    return re.compile("^" + out + "$")


def independent_hits(gt, facts):
    g = defaultdict(dict)
    for f in gt["facts"]:
        g[f["type"]][f["value"]] = f
    ep = {v: f for v, f in g["endpoint"].items()}
    att = defaultdict(list)
    for f in facts:
        att[f["type"]].append(f)
    hits = {t: {} for t in TYPES}
    for t in ("domain_dns", "ip", "service", "technology"):
        vals = {f["value"]: f for f in att[t]}
        for v in g[t]:
            if v in vals:
                hits[t][v] = vals[v]
    by_origin = defaultdict(list)
    for f in att["endpoint"]:
        a = f.get("attrs") or {}
        raw = a.get("path") or urlsplit(f["value"]).path
        q = urlsplit(raw).query or urlsplit(f["value"]).query
        by_origin[a.get("origin")].append((norm_path(raw), q, f))
    for v, f in g["endpoint"].items():
        a = f["attributes"]
        rx, qrx = route_rx(a["route"]), query_rx(a["route"])
        for pth, q, af in by_origin.get(a["origin"], []):
            if rx.match(pth) and route_query_ok(qrx, q):
                hits["endpoint"][v] = af
                break
    exp_att = defaultdict(list)
    for f in att["exposure"]:
        a = f.get("attrs") or {}
        pq = a.get("path") or "/"
        exp_att[(a.get("rule"), a.get("origin"))].append((norm_path(pq), urlsplit(pq).query, f))
    exact = {f["value"]: f for f in att["exposure"]}
    for v, f in g["exposure"].items():
        if v in exact:
            hits["exposure"][v] = exact[v]
            continue
        a = f["attributes"]
        e = ep.get(a.get("endpoint"))
        if not e:
            continue
        rx, qrx = route_rx(e["attributes"]["route"]), query_rx(e["attributes"]["route"])
        for pth, q, af in exp_att.get((a["rule"], e["attributes"]["origin"]), []):
            if rx.match(pth) and route_query_ok(qrx, q):
                hits["exposure"][v] = af
                break
    return g, hits


def _matcher(items):
    """Ham doc lap: fact attacker -> co khop muc nao trong `items` (fact GT) khong (luat nhu independent_hits)."""
    g = defaultdict(dict)
    for f in items:
        g[f["type"]][f["value"]] = f
    eps = [(f["attributes"]["origin"], route_rx(f["attributes"]["route"]), query_rx(f["attributes"]["route"]))
           for f in g["endpoint"].values()]
    exps = defaultdict(list)
    for f in g["exposure"].values():
        e = g["endpoint"].get(f["attributes"].get("endpoint"))
        if e:
            exps[(f["attributes"]["rule"], e["attributes"]["origin"])].append(
                (route_rx(e["attributes"]["route"]), query_rx(e["attributes"]["route"])))
    def hit(f):
        t, a = f["type"], f.get("attrs") or {}
        if t in ("domain_dns", "ip", "service", "technology"):
            return f["value"] in g[t]
        if t == "endpoint":
            raw = a.get("path") or urlsplit(f["value"]).path
            pth, q = norm_path(raw), urlsplit(raw).query or urlsplit(f["value"]).query
            return any(o == a.get("origin") and rx.match(pth) and route_query_ok(qrx, q) for o, rx, qrx in eps)
        pq = a.get("path") or "/"
        return f["value"] in g[t] or any(rx.match(norm_path(pq)) and route_query_ok(qrx, urlsplit(pq).query)
                                         for rx, qrx in exps.get((a.get("rule"), a.get("origin")), []))
    return hit


# DAC TA tang bi loai (doc lap voi reconf.lib.score): fact khop CHI muc waf_protected hoac muc loai them (vd U1-U3)
# -> trung tinh (khong TP, khong FP, khong vao precision).
def independent_fp(gt, facts, neutral=None):
    """Moi fact attacker (loai trong TYPES): khop muc GT duoc tinh -> ok; khong khop nhung khop muc tang bi loai
    (gt.waf_protected + neutral) -> trung tinh; con lai -> FP. -> {loai: (FP, so fact khop, so trung tinh)}.
    Fact khop cung muc GT nhieu lan khong la FP."""
    counted = _matcher(gt["facts"])
    excl = list(((gt.get("waf_protected") or {}).get("facts") or [])) + list(neutral or [])
    excluded = _matcher(excl) if excl else (lambda f: False)
    out = {}
    for t in TYPES:
        seen, fp, ok, neu = set(), 0, 0, 0
        for f in facts:
            if f["type"] != t or f["value"] in seen:
                continue
            seen.add(f["value"])
            if counted(f):
                ok += 1
            elif excluded(f):
                neu += 1
            else:
                fp += 1
        out[t] = (fp, ok, neu)
    return out


def independent_facts(facts, relaxed_facts=None, mode="strict"):
    """DAC TA che do: strict -> chi fact 'exists' (relaxed_exists bi bo qua = trung tinh); relaxed -> hop hai tap."""
    if mode == "strict":
        return list(facts)
    vals = {(f["type"], f["value"]) for f in facts}
    return list(facts) + [f for f in (relaxed_facts or []) if (f["type"], f["value"]) not in vals]


def independent_metrics(per, alphas=(1, 2)):
    """Doc lap: K_eff = loai |GT_k| > 0; macro/U_alpha chi tren K_eff; micro = tong TP / tong GT."""
    eff = [t for t in TYPES if per[t]["total"]]
    k = len(eff)
    tp, tot = sum(per[t]["found"] for t in TYPES), sum(per[t]["total"] for t in TYPES)
    return {"K_eff": k,
            "macro": round(sum(per[t]["found"] / per[t]["total"] for t in eff) / k, 4) if k else None,
            "micro": round(tp / tot, 4) if tot else None,
            "U": {str(a): round(sum((per[t]["found"] - a * per[t]["fp"]) / per[t]["total"] for t in eff) / k, 4)
                  if k else None for a in alphas},
            "fp_empty_types": {t: per[t]["fp"] for t in TYPES if not per[t]["total"]}}


def harness_recall(gt, facts, relaxed_facts=None, mode="strict", neutral=None):
    """Harness (reconf.lib.score) tinh lai tren cung du lieu -- CHI de doi chieu, khong dung de tinh."""
    sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
    from reconf.lib import score as SC
    fd = {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in facts}
    rd = {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in relaxed_facts or []}
    return SC.recall(gt, fd, relaxed_facts=rd, mode=mode, neutral=neutral)[0]


def independent_all(gt, facts, relaxed_facts=None, mode="strict", neutral=None):
    """Bang tung loai + chi so, hoan toan doc lap (dung trong main va test)."""
    fs = independent_facts(facts, relaxed_facts, mode)
    g, hits = independent_hits(gt, fs)
    per = {t: {"total": len(g[t]), "found": len(hits[t])} for t in TYPES}
    for t, (fp, ok, neu) in independent_fp(gt, fs, neutral).items():
        per[t].update({"fp": fp, "n_facts": fp + ok, "neutral": neu,
                       "precision": round(ok / (fp + ok), 4) if fp + ok else None})
    return per, independent_metrics(per)


def pick(values, n=10):
    return sorted(values, key=lambda v: hashlib.sha256(v.encode()).hexdigest())[:n]


def main(v, src=None, diag=None):
    e = os.path.join(src, "export") if src else os.path.join(EXP, v)
    gt = json.load(open(os.path.join(e, "gt.json"), encoding="utf-8"))
    facts = json.load(open(os.path.join(e, "attacker_facts.json"), encoding="utf-8"))
    lr = json.load(open(os.path.join(e, "lib_result.json"), encoding="utf-8"))
    g, hits = independent_hits(gt, facts)
    checks, per, samples = [], {}, {}
    labels = None
    if diag:
        d = json.load(open(diag, encoding="utf-8"))["variants"][v]
        labels = defaultdict(dict)
        for x in d["items"]:
            labels[x["type"]][x["value"]] = (x["label"], x["evidence"])
    for t in TYPES:
        tot, found = len(g[t]), len(hits[t])
        missed = sorted(set(g[t]) - set(hits[t]))
        lib = lr["recall_main"]["per_type"][t]
        per[t] = {"total": tot, "found": found, "missed": len(missed),
                  "lib_found": lib["found"], "lib_total": lib["total"]}
        checks.append((f"{t}: doc lap {found}/{tot} == lib {lib['found']}/{lib['total']}",
                       (found, tot) == (lib["found"], lib["total"])))
        checks.append((f"{t}: tong = tim thay + truot ({tot} = {found} + {len(missed)})", tot == found + len(missed)))
        if labels is not None:
            lab_n = defaultdict(int)
            for m in missed:
                lab_n[labels[t].get(m, ("KHONG_NHAN", None))[0]] += 1
            per[t]["labels"] = dict(lab_n)
            checks.append((f"{t}: truot = tong nhan ({len(missed)} = {sum(lab_n.values())}), khong muc thieu nhan",
                           len(missed) == sum(lab_n.values()) and "KHONG_NHAN" not in lab_n))
            checks.append((f"{t}: moi muc nhan trong diag deu la muc truot that", set(labels[t]) == set(missed)))
            per[t]["U"] = sum(n for k, n in lab_n.items() if k in U)
            per[t]["M4"] = sum(n for k, n in lab_n.items() if k in M4)
        samples[t] = {"found": [{"gt": x, "attacker": hits[t][x]["value"], "action": hits[t][x].get("action"),
                                 "step": hits[t][x].get("step")} for x in pick(list(hits[t]))],
                      "missed": [{"gt": x, "label": (labels[t].get(x, (None,))[0] if labels else None),
                                  "evidence": (labels[t].get(x, (None, None))[1] if labels else None)}
                                 for x in pick(missed)]}
    for t, (fp, ok, neu) in independent_fp(gt, facts).items():
        per[t]["fp"], per[t]["n_facts"], per[t]["neutral"] = fp, fp + ok, neu
        per[t]["precision"] = round(ok / (fp + ok), 4) if fp + ok else None
    im = independent_metrics(per)
    macro = im["macro"]
    # run cu: thu vien lam tron recall tung loai TRUOC khi lay trung binh -> chenh <= 1e-4 la do lam tron
    checks.append((f"macro doc lap (K_eff={im['K_eff']}) {macro} ~ lib {lr['recall_main']['macro']} (|d| <= 1e-4)",
                   macro is not None and abs(macro - lr["recall_main"]["macro"]) <= 1e-4))
    # harness tinh lai tren cung du lieu (FP/trung tinh theo dinh nghia hien hanh; lib_result cu co the theo dinh nghia cu)
    hr = harness_recall(gt, facts)
    src_h = "harness tinh lai"
    for t in TYPES:
        checks.append((f"{t}: FP doc lap {per[t]['fp']} == {src_h} {hr['per_type'][t]['fp']}; precision "
                       f"{per[t]['precision']} == {hr['per_type'][t]['precision']}",
                       (per[t]["fp"], per[t]["precision"]) == (hr["per_type"][t]["fp"], hr["per_type"][t]["precision"])))
    checks.append((f"K_eff {im['K_eff']} == {src_h} {hr['K_eff']}; micro {im['micro']} == {hr['micro']}",
                   (im["K_eff"], im["micro"]) == (hr["K_eff"], hr["micro"])))
    checks.append((f"U_alpha doc lap {im['U']} == {src_h} {hr['U']}", im["U"] == hr["U"]))
    checks.append((f"FP loai GT rong {im['fp_empty_types']} == {src_h} {hr['fp_empty_types']}",
                   im["fp_empty_types"] == hr["fp_empty_types"]))
    checks.append((f"trung tinh (waf_protected) doc lap {[per[t]['neutral'] for t in TYPES]} == {src_h} "
                   f"{[hr['per_type'][t]['neutral'] for t in TYPES]}",
                   all(per[t]["neutral"] == hr["per_type"][t]["neutral"] for t in TYPES)))
    # che do relaxed: gt_relaxed.json + fact exists + relaxed_exists (attacker_relaxed.json; neu khong co -> rong)
    rel_out = None
    rp = os.path.join(e, "gt_relaxed.json")
    if os.path.exists(rp):
        rgt = json.load(open(rp, encoding="utf-8"))
        ap = os.path.join(e, "attacker_relaxed.json")
        rfacts = json.load(open(ap, encoding="utf-8")) if os.path.exists(ap) else []
        rper, rim = independent_all(rgt, facts, rfacts, "relaxed")
        rh = harness_recall(rgt, facts, rfacts, "relaxed")
        checks.append((f"[relaxed] doc lap TP/FP/trung tinh == harness ({len(rfacts)} fact relaxed_exists)",
                       all((rper[t]["found"], rper[t]["fp"], rper[t]["neutral"]) ==
                           (rh["per_type"][t]["found"], rh["per_type"][t]["fp"], rh["per_type"][t]["neutral"])
                           for t in TYPES)))
        checks.append((f"[relaxed] macro {rim['macro']} / micro {rim['micro']} / U {rim['U']} == harness "
                       f"{rh['macro']} / {rh['micro']} / {rh['U']}",
                       (rim["macro"], rim["micro"], rim["U"]) == (rh["macro"], rh["micro"], rh["U"])))
        sper, sim = independent_all(gt, facts, rfacts, "strict")
        checks.append(("[strict] relaxed_exists trung tinh: so lieu khong doi khi them fact relaxed",
                       sim == im and all(sper[t]["fp"] == per[t]["fp"] for t in TYPES)))
        rel_out = {"per_type": rper, **rim, "n_relaxed_facts": len(rfacts)}
    out = {"variant": v, "per_type": per, "macro": macro, "K_eff": im["K_eff"], "micro": im["micro"], "U": im["U"],
           "fp_empty_types": im["fp_empty_types"], "relaxed": rel_out,
           "checks": [{"check": c, "ok": ok} for c, ok in checks], "samples": samples}
    if labels is not None:
        def adj(drop):
            r = []
            for t in TYPES:
                den = per[t]["total"] - per[t]["U"] - (per[t]["M4"] if drop else 0)
                if den > 0:
                    r.append(per[t]["found"] / den)
            return round(sum(r) / len(r), 4) if r else None
        out["recall_i"], out["recall_ii"] = adj(False), adj(True)
        if diag:
            d = json.load(open(diag, encoding="utf-8"))["variants"][v]
            checks2 = [(f"(i) doc lap {out['recall_i']} ~ diag {d['recall_i_drop_U']['macro']} (|d| <= 1e-4)",
                        abs(out["recall_i"] - d["recall_i_drop_U"]["macro"]) <= 1e-4),
                       (f"(ii) doc lap {out['recall_ii']} ~ diag {d['recall_ii_drop_U_M4']['macro']} (|d| <= 1e-4)",
                        abs(out["recall_ii"] - d["recall_ii_drop_U_M4"]["macro"]) <= 1e-4)]
            out["checks"] += [{"check": c, "ok": ok} for c, ok in checks2]
    out["ok"] = all(c["ok"] for c in out["checks"])
    os.makedirs(os.path.join(EXP, "diag"), exist_ok=True)
    base = os.path.join(EXP, "diag", f"ceiling_check_{v}")
    with open(base + ".json", "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False, default=str)
    md = [f"# Kiem tra cong thuc tran doc lap - {v}", "", f"ok = {out['ok']}", ""]
    md += [f"- [{'x' if c['ok'] else ' '}] {c['check']}" for c in out["checks"]]
    md += ["", "| loai | GT | TP | FP | precision | recall |", "|---|---|---|---|---|---|"]
    md += [f"| {t} | {per[t]['total']} | {per[t]['found']} | {per[t]['fp']} | {per[t]['precision']} | "
           f"{round(per[t]['found'] / per[t]['total'], 4) if per[t]['total'] else 'n/a (GT rong)'} |" for t in TYPES]
    md += ["", f"macro (K_eff={out['K_eff']}) = {out['macro']}; micro = {out['micro']}; U_alpha = {out['U']}; "
           f"FP tren loai GT rong = {out['fp_empty_types']}"]
    for t in TYPES:
        md += ["", f"## {t}", "", "| tim thay (GT) | fact attacker | action |", "|---|---|---|"]
        md += [f"| `{x['gt']}` | `{x['attacker']}` | {x['action']} |" for x in samples[t]["found"]]
        md += ["", "| truot (GT) | nhan | bang chung |", "|---|---|---|"]
        md += [f"| `{x['gt']}` | {x['label']} | {json.dumps(x['evidence'], ensure_ascii=False)[:160]} |"
               for x in samples[t]["missed"]]
    with open(base + ".md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    return out


if __name__ == "__main__":
    v = sys.argv[1]
    src = sys.argv[sys.argv.index("--src") + 1] if "--src" in sys.argv else None
    diag = sys.argv[sys.argv.index("--diag") + 1] if "--diag" in sys.argv else None
    r = main(v, src, diag)
    for c in r["checks"]:
        print(("OK  " if c["ok"] else "SAI ") + c["check"])
    sys.exit(0 if r["ok"] else 1)
