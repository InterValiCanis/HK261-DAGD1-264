"""TASK 36(b)(c) — phân tích sau phản biện (đã xem dữ liệu). Offline, không chạy lab, không đổi GT/ngưỡng/số pilot.

(b) Tập FP endpoint/exposure của các run fill pilot (cùng bộ chấm Q1: SC.recall + D21.scorer_gt, như
    p7_pilot_summary.score_run) -> mẫu phân tầng (phương pháp x biến thể x B, hạt giống cố định) 100 endpoint + 30
    exposure, gán nhãn nguyên nhân THEO LUẬT từ bằng chứng phản hồi có lưu (status, đường dẫn, origin; run không lưu
    thân trang) — "tác giả gán nhãn, chưa độc lập". Luật cũng áp cho TOÀN BỘ FP để ước lượng precision endpoint khi
    các nhóm thuộc ĐỊNH NGHĨA GT chuyển sang tầng trung tính.
(c) Độ nhạy 400/500: route GT chính mà oracle (audit gt_v3) CHỈ thấy 400/500 -> trung tính; chấm lại recall chính
    cho EV4 vòng 2 và pilot (trung vị theo phương pháp x B).

    python scripts/t36_fp_400500.py [--pilot-src D:/wt_pkg_home --pilot-src D:/wt_pkg_azure] [--r2-src D:/round2_src]
        -> exports/p7/fp_400500.{md,json}
"""
import argparse
import glob
import hashlib
import json
import os
import random
import re
import statistics as S
import sys
from collections import Counter, defaultdict
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from reconf.lib import score as SC, storage as ST  # noqa: E402
from v2 import generate as gen  # noqa: E402
from v2.gt.routes import normalize_route, alias_of, is_static  # noqa: E402
import gt_v3_21d as D21  # noqa: E402

LABEL = "phân tích sau phản biện (đã xem dữ liệu) — TASK 36(b)(c); nhãn nguyên nhân: tác giả gán nhãn, chưa độc lập"
OUT = os.path.join(ROOT, "exports", "p7", "fp_400500")
VARIANTS = D21.VARIANTS
FILL5 = ["greedy_static", "ucb", "linucb_cost_only", "random_fill", "eps_greedy"]
FILL_ALL = FILL5 + ["best_fixed_dev_fill", "oracle_fixed", "dp_privileged"]
BS = [1000, 2500, 5000, 10000]
SEED = 3602
N_EP, N_EXP = 100, 30
# nhãn; GT_DEF = nhóm thuộc định nghĩa GT (chuyển được sang trung tính khi đổi định nghĩa), còn lại = lỗi phía attacker
LABELS = ["url_form", "static_not_in_gt", "route_400_500", "soft404_fingerprint", "classifier_other", "neutral_unknown"]
GT_DEF = ("url_form", "static_not_in_gt", "route_400_500")
STATIC_LIKE = re.compile(r"\.(json|xml|txt|md|map|yml|yaml|csv|bak|old|log|zip|gz|tar|sql|db|pdf|webmanifest)$", re.I)
FP_DOMINANT = (0.8, 20)          # soft-404/fingerprint: >=80% FP endpoint cùng origin cùng status, >=20 fact


def _j(p):
    return json.load(open(p, encoding="utf-8"))


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def stat(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None
    q = S.quantiles(xs, n=4) if len(xs) > 1 else [xs[0]] * 3
    return {"n": len(xs), "median": round(S.median(xs), 4), "q1": round(q[0], 4), "q3": round(q[2], 4),
            "min": round(min(xs), 4), "max": round(max(xs), 4)}


# ---------------------------------------------------------------- GT
def load_gt(base, v):
    tid, seed = v.split("-s")
    m = gen.resolve(tid, int(seed))
    gt3, audit = D21.load_v3(base, v)
    assert gen.manifest_hash(m) == gt3["manifest_sha256"], v
    g3, neu = D21.scorer_gt(gt3, m)
    return g3, neu, audit


def only_400_500(g3, audit):
    """Route GT chính (endpoint) mà mọi dòng audit tầng main cùng origin+pattern có oracle_status thuộc {400, 500}."""
    st = defaultdict(set)
    for a in audit:
        if a.get("tier") == "main":
            st[(a["origin"], a["pattern"])].add(a.get("oracle_status"))
    out = []
    for f in g3["facts"]:
        if f["type"] != "endpoint":
            continue
        at = f["attributes"]
        s = st.get((at["origin"], at["route"])) or set()
        if s and s <= {400, 500}:
            out.append(f["value"])
    return out


def gt_shift(g3, neu, values):
    """GT mới: route `values` (và exposure gắn vào chúng) rời GT chính -> danh sách trung tính."""
    vs = set(values)
    ep = {f["value"] for f in g3["facts"] if f["type"] == "endpoint" and f["value"] in vs}
    moved = [f for f in g3["facts"] if (f["type"] == "endpoint" and f["value"] in ep)
             or (f["type"] == "exposure" and (f["attributes"] or {}).get("endpoint") in ep)]
    mv = {id(f) for f in moved}
    keep = [f for f in g3["facts"] if id(f) not in mv]
    extra = [{"type": f["type"], "value": f["value"], "attributes": f["attributes"]} for f in moved]
    return {**g3, "facts": keep}, list(neu) + extra, {"endpoint": len(ep), "exposure": len(moved) - len(ep)}


# ---------------------------------------------------------------- FP (cùng logic SC.recall, rules=True, verified=None)
def fp_sets(gt, fd, neutral):
    fs = SC.scored_facts(fd)
    hits, _ = SC.match(gt, fs)
    nitems = SC.neutral_items(gt, neutral)
    nhits = SC.match({"facts": nitems}, fs)[0] if nitems else {t: {} for t in SC.TYPES}
    ep_rule = {}
    for (t, v), info in fs.items():
        if t == "endpoint":
            rr = SC.neutral_rule(gt, t, info) or SC.origin_rule(gt, t, info, set(), nitems)
            if rr:
                a = info.get("attrs") or {}
                ep_rule[(a.get("origin"), a.get("path"))] = rr
    out = {}
    for t in ("endpoint", "exposure"):
        matched = {a for vs in hits[t].values() for a in vs}
        neu = {a for vs in nhits[t].values() for a in vs} - matched
        fp = []
        for (ft, v), info in fs.items():
            if ft != t or v in matched or v in neu:
                continue
            a = info.get("attrs") or {}
            rr = (SC.neutral_rule(gt, t, info) or (ep_rule.get((a.get("origin"), a.get("path"))) if t == "exposure" else None)
                  or SC.origin_rule(gt, t, info, set(), nitems))
            if rr:
                neu.add(v)
                continue
            fp.append(v)
        out[t] = {"matched": len(matched), "neutral": len(neu), "fp": sorted(fp)}
    return out


# ---------------------------------------------------------------- luật gán nhãn
def _forms(path):
    p = (path or "/").split("#")[0]
    base = p.split("?")[0] or "/"
    c = {base, base.rstrip("/") or "/", (base.rstrip("/") or "") + "/", base.lower(), (base.rstrip("/") or "/").lower()}
    c.discard(p)
    return [x for x in c if x != p] + ([base] if base != p else [])


def label_endpoint(gt, nitems, info, ctx):
    """Trả (nhãn, lý do). ctx: {(origin,status)->n, origin->n} của FP endpoint cùng run."""
    a = info.get("attrs") or {}
    o, path, st = a.get("origin"), a.get("path") or "/", a.get("status")
    d = alias_of(gt.get("routing"), o) if gt.get("routing") and o else None
    idx = ctx["idx"]
    for oo in [o] + ([d] if d and d != o else []):
        for q in _forms(path):
            route = normalize_route(q)
            if any(rx.match(route) for rx, _ in idx.get(oo, [])):
                return "url_form", f"dạng {q!r} (origin {oo}) khớp mục GT/trung tính"
    p0 = path.split("?")[0]
    if STATIC_LIKE.search(p0) or is_static(p0):
        return "static_not_in_gt", "phần mở rộng kiểu file tĩnh/tài liệu ngoài STATIC_EXT"
    if st in (400, 500):
        return "route_400_500", f"status {st}"
    n_o = ctx["o"].get(o, 0)
    n_os = ctx["os"].get((o, st), 0)
    if n_o >= FP_DOMINANT[1] and n_os / n_o >= FP_DOMINANT[0]:
        return "soft404_fingerprint", f"{n_os}/{n_o} FP cùng origin trả status {st}"
    if st is not None and 200 <= st < 300:
        return "classifier_other", f"status {st}, không có dấu hiệu soft-404 theo status"
    return "neutral_unknown", f"status {st}"


_IDX = {}


def label_run(gt, neu, fd, fps):
    nitems = SC.neutral_items(gt, neu)
    key = id(gt)
    if key not in _IDX:
        _IDX[key] = SC._ep_index([f for f in list(gt["facts"]) + list(nitems) if (f.get("attributes") or {}).get("route")])
    ctx = {"o": Counter(), "os": Counter(), "idx": _IDX[key]}
    for v in fps["endpoint"]["fp"]:
        a = fd[("endpoint", v)]["attrs"]
        ctx["o"][a.get("origin")] += 1
        ctx["os"][(a.get("origin"), a.get("status"))] += 1
    ep_lab = {}
    for v in fps["endpoint"]["fp"]:
        ep_lab[v] = label_endpoint(gt, nitems, fd[("endpoint", v)], ctx)
    by_op = {(fd[("endpoint", v)]["attrs"].get("origin"), fd[("endpoint", v)]["attrs"].get("path")): ep_lab[v]
             for v in ep_lab}
    ep_status = {(i["attrs"].get("origin"), i["attrs"].get("path")): i["attrs"].get("status")
                 for (t, _), i in fd.items() if t == "endpoint"}
    ex_lab = {}
    for v in fps["exposure"]["fp"]:
        a = fd[("exposure", v)]["attrs"]
        k = (a.get("origin"), a.get("path"))
        if k in by_op:
            lab, why = by_op[k]
            ex_lab[v] = (lab, f"theo endpoint FP cùng origin+đường dẫn: {why}")
        elif a.get("header") or a.get("evidence"):
            ex_lab[v] = ("classifier_other", f"quy tắc {a.get('rule')} theo header, không khớp mục GT")
        else:
            st = ep_status.get(k)
            ex_lab[v] = (("classifier_other", f"endpoint cùng đường dẫn là TP/trung tính (status {st}); quy tắc "
                                              f"{a.get('rule')} không có trong GT")
                         if k in ep_status else ("neutral_unknown", "không có endpoint cùng đường dẫn"))
    return ep_lab, ex_lab


# ---------------------------------------------------------------- nạp run
def pilot_runs(srcs):
    for root in srcs:
        for f in sorted(glob.glob(os.path.join(root, "exports", "p7", "runs", "*", "*", "run.json"))):
            d = os.path.dirname(f)
            v, name = os.path.basename(os.path.dirname(d)), os.path.basename(d)
            m = re.match(r"(.+)_B(\d+)$", name)
            if v in VARIANTS and m and m.group(1) in FILL_ALL and os.path.exists(os.path.join(d, "policy_log.jsonl")):
                yield v, m.group(1), int(m.group(2)), d


def facts_of(d, sub=""):
    man = _j(os.path.join(d, sub, "run_manifest.json"))
    run = _j(os.path.join(d, sub, "run.json")) if os.path.exists(os.path.join(d, sub, "run.json")) else {}
    slot = int(man.get("slot") or run.get("slot") or 0)
    um = (lambda x: x)
    if slot:
        from reconf.lib.slot import Slot
        um = Slot(slot).unmap_ip
    F = _j(os.path.join(d, sub, "attacker_facts.json"))
    return {(f["type"], um(f["value"])): {"attrs": f.get("attrs") or {}} for f in F}


def strat_sample(pool, n, seed):
    """pool: [(stratum, item)]; xáo trong từng tầng (hạt cố định), rút vòng tròn qua các tầng (thứ tự tầng cũng xáo)."""
    rnd = random.Random(seed)
    by = defaultdict(list)
    for s, it in pool:
        by[s].append(it)
    keys = sorted(by)
    rnd.shuffle(keys)
    for k in keys:
        rnd.shuffle(by[k])
    out, i = [], 0
    while len(out) < n and any(by[k] for k in keys):
        k = keys[i % len(keys)]
        if by[k]:
            out.append((k, by[k].pop()))
        i += 1
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--pilot-src", action="append", default=[])
    ap.add_argument("--r2-src", default="D:/round2_src")
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    srcs = a.pilot_src or ["D:/wt_pkg_home", "D:/wt_pkg_azure"]
    G = {v: load_gt(a.v3, v) for v in VARIANTS}
    shift = {}
    for v, (g3, neu, audit) in G.items():
        vals = only_400_500(g3, audit)
        g2, n2, cnt = gt_shift(g3, neu, vals)
        shift[v] = {"routes": sorted(vals), "moved": cnt, "gt": g2, "neu": n2}
    res = {"label": LABEL, "seed": SEED, "rules": {
        "order": LABELS, "gt_definition_groups": list(GT_DEF),
        "url_form": "biến thể đường dẫn (bỏ/thêm '/', bỏ query, chữ thường; origin gốc hoặc alias theo bảng định tuyến) "
                    "khớp mục GT chính hoặc trung tính",
        "static_not_in_gt": "đuôi file tĩnh/tài liệu ngoài STATIC_EXT của bộ chấm: " + STATIC_LIKE.pattern,
        "route_400_500": "fact endpoint status 400/500 (GT chỉ tính route oracle thấy; bộ phân loại coi 400/500 là tồn tại)",
        "soft404_fingerprint": f">= {FP_DOMINANT[0]:.0%} FP endpoint cùng origin trong run có cùng status (>= {FP_DOMINANT[1]} fact)"
                               " — run không lưu thân trang nên chỉ dùng status",
        "classifier_other": "status 2xx không thuộc nhóm trên; exposure theo header/quy tắc không có trong GT",
        "neutral_unknown": "còn lại (3xx/401/403 không trội)"},
        "inputs": {"v3": {v: {"gt": sha(os.path.join(a.v3, v, "run1", "gt_v3_final.json")),
                              "audit": sha(os.path.join(a.v3, v, "run1", "audit.jsonl"))} for v in VARIANTS}},
        "c_moved": {v: {"n_routes": len(s["routes"]), "moved": s["moved"], "routes": s["routes"]} for v, s in shift.items()}}
    pool_ep, pool_ex, per_run, pop = [], [], [], Counter()
    pop_ex = Counter()
    for v, meth, B, d in pilot_runs(srcs):
        g3, neu, _ = G[v]
        fd = facts_of(d)
        fps = fp_sets(g3, fd, neu)
        r0 = SC.recall(g3, fd, neutral=neu)[0]
        r1 = SC.recall(shift[v]["gt"], fd, neutral=shift[v]["neu"])[0]
        ep_lab, ex_lab = label_run(g3, neu, fd, fps)
        cnt = Counter(lab for lab, _ in ep_lab.values())
        m_ep = fps["endpoint"]["matched"]
        n_fp = len(fps["endpoint"]["fp"])
        n_gd = sum(cnt[x] for x in GT_DEF)
        assert n_fp == (r0["per_type"]["endpoint"]["fp"] or 0), (d, n_fp, r0["per_type"]["endpoint"]["fp"])
        per_run.append({"variant": v, "method": meth, "B": B, "fill5": meth in FILL5,
                        "macro": r0["macro"], "macro_400500": r1["macro"],
                        "ep_recall": r0["per_type"]["endpoint"]["recall"], "ep_recall_400500": r1["per_type"]["endpoint"]["recall"],
                        "ep_matched": m_ep, "ep_fp": n_fp, "ep_fp_by_label": dict(cnt),
                        "ep_precision": round(m_ep / (m_ep + n_fp), 4) if m_ep + n_fp else None,
                        "ep_precision_gtdef_neutral": round(m_ep / (m_ep + n_fp - n_gd), 4) if m_ep + n_fp - n_gd else None,
                        "ex_fp": len(ex_lab), "ex_fp_by_label": dict(Counter(lab for lab, _ in ex_lab.values()))})
        if meth in FILL5:
            pop.update(cnt)
            pop_ex.update(lab for lab, _ in ex_lab.values())
            for fv, (lab, why) in ep_lab.items():
                at = fd[("endpoint", fv)]["attrs"]
                pool_ep.append(((meth, v, B), {"variant": v, "method": meth, "B": B, "fact": fv, "status": at.get("status"),
                                                "label": lab, "why": why}))
            for fv, (lab, why) in ex_lab.items():
                at = fd[("exposure", fv)]["attrs"]
                pool_ex.append(((meth, v, B), {"variant": v, "method": meth, "B": B, "fact": fv, "rule": at.get("rule"),
                                                "label": lab, "why": why}))
        print(v, meth, B, "fp_ep", n_fp, dict(cnt), "macro", r0["macro"], "->", r1["macro"], flush=True)
    s_ep = [x for _, x in strat_sample(pool_ep, N_EP, SEED)]
    s_ex = [x for _, x in strat_sample(pool_ex, N_EXP, SEED + 1)]
    res["b_population"] = {"n_fill5_runs": sum(1 for r in per_run if r["fill5"]),
                           "endpoint_fp": sum(pop.values()), "endpoint_by_label": {k: pop.get(k, 0) for k in LABELS},
                           "exposure_fp": sum(pop_ex.values()), "exposure_by_label": {k: pop_ex.get(k, 0) for k in LABELS},
                           "n_strata_with_fp": len({s for s, _ in pool_ep})}
    res["b_sample"] = {"endpoint": s_ep, "exposure": s_ex,
                       "endpoint_by_label": dict(Counter(x["label"] for x in s_ep)),
                       "exposure_by_label": dict(Counter(x["label"] for x in s_ex))}
    prec = {}
    for m in FILL5:
        prec[m] = {}
        for B in BS:
            rs = [r for r in per_run if r["method"] == m and r["B"] == B]
            prec[m][str(B)] = {"precision": stat([r["ep_precision"] for r in rs]),
                               "precision_gtdef_neutral": stat([r["ep_precision_gtdef_neutral"] for r in rs]),
                               "delta": stat([None if r["ep_precision"] is None or r["ep_precision_gtdef_neutral"] is None
                                              else r["ep_precision_gtdef_neutral"] - r["ep_precision"] for r in rs])}
    res["b_precision_change"] = prec
    sens = {}
    for m in FILL_ALL:
        sens[m] = {}
        for B in BS:
            rs = [r for r in per_run if r["method"] == m and r["B"] == B]
            sens[m][str(B)] = {"macro": stat([r["macro"] for r in rs]), "macro_400500": stat([r["macro_400500"] for r in rs]),
                               "delta": stat([r["macro_400500"] - r["macro"] for r in rs if r["macro"] is not None]),
                               "ep_recall": stat([r["ep_recall"] for r in rs]),
                               "ep_recall_400500": stat([r["ep_recall_400500"] for r in rs])}
    res["c_pilot"] = sens
    r2 = {}
    for v in VARIANTS:
        if not os.path.isdir(os.path.join(a.r2_src, v, "export")):
            r2[v] = {"missing": True}
            continue
        g3, neu, _ = G[v]
        fd = facts_of(os.path.join(a.r2_src, v), "export")
        r0 = SC.recall(g3, fd, neutral=neu)[0]
        r1 = SC.recall(shift[v]["gt"], fd, neutral=shift[v]["neu"])[0]
        r2[v] = {"macro": r0["macro"], "macro_400500": r1["macro"],
                 "ep_recall": r0["per_type"]["endpoint"]["recall"], "ep_recall_400500": r1["per_type"]["endpoint"]["recall"],
                 "pass_085": r0["macro"] >= 0.85, "pass_085_400500": r1["macro"] >= 0.85,
                 "facts_sha256": sha(os.path.join(a.r2_src, v, "export", "attacker_facts.json"))}
    ref = _j(os.path.join(ROOT, "exports", "p4", "round2", "summary.json"))["variants"]
    res["c_ev4_round2"] = {"variants": r2,
                           "reproduces_round2_summary": all(abs(r2[v]["macro"] - ref[v]["macro"]) < 1e-4
                                                            for v in VARIANTS if not r2[v].get("missing")),
                           "n_pass_085": sum(1 for x in r2.values() if x.get("pass_085")),
                           "n_pass_085_400500": sum(1 for x in r2.values() if x.get("pass_085_400500")),
                           "median_macro": stat([x["macro"] for x in r2.values() if "macro" in x]),
                           "median_macro_400500": stat([x["macro_400500"] for x in r2.values() if "macro" in x])}
    res["per_run"] = per_run
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    ST.write_json_atomic(a.out + ".json", res)
    ST.write_text_atomic(a.out + ".md", render(res))
    print(json.dumps({"pop": res["b_population"], "r2": {k: res["c_ev4_round2"][k] for k in
                                                         ("reproduces_round2_summary", "n_pass_085", "n_pass_085_400500")}},
                     ensure_ascii=False))


def _f(x, k="median"):
    return "-" if not x else f"{x[k]:.3f}"


def render(r):
    md = [f"# TASK 36(b)(c) — FP endpoint/exposure và độ nhạy 400/500", "", f"> {r['label']}", "",
          "## (b) Nguyên nhân FP (luật, toàn bộ FP của 5 phương pháp fill)", "",
          f"Run fill (5 phương pháp): {r['b_population']['n_fill5_runs']}; FP endpoint {r['b_population']['endpoint_fp']}, "
          f"FP exposure {r['b_population']['exposure_fp']}. Nhóm thuộc định nghĩa GT: {', '.join(GT_DEF)}.", "",
          "| nhãn | FP endpoint (toàn bộ) | mẫu endpoint (100) | FP exposure (toàn bộ) | mẫu exposure (30) |", "|---|---|---|---|---|"]
    bp, bs = r["b_population"], r["b_sample"]
    for k in LABELS:
        md.append(f"| {k} | {bp['endpoint_by_label'][k]} ({bp['endpoint_by_label'][k] / max(1, bp['endpoint_fp']):.1%}) | "
                  f"{bs['endpoint_by_label'].get(k, 0)} | {bp['exposure_by_label'][k]} | {bs['exposure_by_label'].get(k, 0)} |")
    md += ["", "Luật:", ""] + [f"- **{k}**: {r['rules'][k]}" for k in LABELS]
    md += ["", "### Precision endpoint nếu nhóm định nghĩa GT chuyển sang trung tính (trung vị theo run)", "",
           "| phương pháp | B | precision | precision (nhóm GT → trung tính) | Δ trung vị [min–max] |", "|---|---|---|---|---|"]
    for m, d in r["b_precision_change"].items():
        for B, x in d.items():
            dl = x["delta"]
            md.append(f"| {m} | {B} | {_f(x['precision'])} | {_f(x['precision_gtdef_neutral'])} | "
                      f"{_f(dl)} [{_f(dl, 'min')}–{_f(dl, 'max')}] |")
    md += ["", "### Mẫu endpoint (100, phân tầng phương pháp × biến thể × B, hạt " + str(r["seed"]) + ")", "",
           "| # | biến thể | phương pháp | B | fact | status | nhãn | lý do |", "|---|---|---|---|---|---|---|---|"]
    for i, x in enumerate(bs["endpoint"], 1):
        md.append(f"| {i} | {x['variant']} | {x['method']} | {x['B']} | `{x['fact']}` | {x['status']} | {x['label']} | {x['why']} |")
    md += ["", "### Mẫu exposure (30)", "", "| # | biến thể | phương pháp | B | fact | nhãn | lý do |", "|---|---|---|---|---|---|---|"]
    for i, x in enumerate(bs["exposure"], 1):
        md.append(f"| {i} | {x['variant']} | {x['method']} | {x['B']} | `{x['fact']}` | {x['label']} | {x['why']} |")
    c2 = r["c_ev4_round2"]
    md += ["", "## (c) Độ nhạy 400/500 (route GT chính oracle chỉ thấy 400/500 → trung tính)", "",
           "Route chuyển: " + ", ".join(f"{v} {x['n_routes']}" for v, x in r["c_moved"].items()), "",
           f"### EV4 vòng 2 (tái lập summary vòng 2: {c2['reproduces_round2_summary']})", "",
           "| biến thể | macro | macro (400/500 trung tính) | recall endpoint | → | ≥0.85 trước/sau |", "|---|---|---|---|---|---|"]
    for v, x in c2["variants"].items():
        if x.get("missing"):
            md.append(f"| {v} | thiếu | | | | |")
            continue
        md.append(f"| {v} | {x['macro']:.4f} | {x['macro_400500']:.4f} | {x['ep_recall']} | {x['ep_recall_400500']} | "
                  f"{x['pass_085']}/{x['pass_085_400500']} |")
    md += ["", f"Đạt 0,85: {c2['n_pass_085']} → {c2['n_pass_085_400500']}; trung vị macro {_f(c2['median_macro'])} → "
           f"{_f(c2['median_macro_400500'])}.", "", "### Pilot (trung vị macro theo phương pháp × B)", "",
           "| phương pháp | B | macro | macro (400/500 trung tính) | Δ trung vị [min–max] |", "|---|---|---|---|---|"]
    for m, d in r["c_pilot"].items():
        for B, x in d.items():
            md.append(f"| {m} | {B} | {_f(x['macro'])} | {_f(x['macro_400500'])} | {_f(x['delta'])} "
                      f"[{_f(x['delta'], 'min')}–{_f(x['delta'], 'max')}] |")
    return "\n".join(md) + "\n"


if __name__ == "__main__":
    main()
