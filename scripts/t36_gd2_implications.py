"""TASK 36(a) — phân tích sau phản biện (đã xem dữ liệu): tái lập các số Claude chat đã tính cho báo cáo.

    python scripts/t36_gd2_implications.py  -> exports/p7/gd2_implications.{md,json}

Đầu vào (sha256 ghi kèm): exports/p7/pilot_summary.json, exports/p7/ustar.json, exports/p7/supp32b_summary.json.
(i)   U*/V theo biến thể × B: đối thủ fixed_default (B <= 5000, supp32b at_B) và fixed_all (B = 10000, pilot); U* t03 dùng
      bản "vòng 2 chạy lại AIMD" (U* 429). Trung vị/min/max/số biến thể có tỉ số < 1,15.
(ii)  V/U* trung vị theo B của từng phương pháp fill; phương pháp tốt nhất.
(iii) recall macro/micro/hạ tầng/ứng dụng/bỏ-một-loại, U1, precision_11 endpoint cho 5 phương pháp fill ở B = 1000, 10000.
(iv)  tỉ lệ cảnh báo luật RANGE trên tổng Suricata ở lượt fill; Spearman trong từng B: range~conns, range~spent,
      ET/GPL~conns, ET/GPL~spent.
Không đổi số pilot đã khoá; chỉ đọc.
"""
import hashlib
import json
import os
import statistics as S
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from reconf.lib import storage as ST  # noqa: E402

INP = {k: os.path.join(ROOT, "exports", "p7", f) for k, f in
       (("pilot", "pilot_summary.json"), ("ustar", "ustar.json"), ("supp32b", "supp32b_summary.json"))}
OUT = os.path.join(ROOT, "exports", "p7", "gd2_implications")
LABEL = "phân tích sau phản biện (đã xem dữ liệu) — TASK 36(a)"
FILL5 = ["greedy_static", "ucb", "linucb_cost_only", "random_fill", "eps_greedy"]
FILL_ALL = FILL5 + ["best_fixed_dev_fill", "oracle_fixed", "dp_privileged"]
INFRA = ["domain_dns", "ip", "service", "technology"]
APP = ["endpoint", "exposure"]
TYPES = INFRA + APP
BS = ["1000", "2500", "5000", "10000"]
REF = {"fixed_all_10000": {"median": 1.05, "min": 0.98, "max": 1.07, "n_lt_1_15": 8},
       "fixed_default": {"1000": {"median": 1.15, "n_lt_1_15": 4}, "2500": {"median": 1.15, "n_lt_1_15": 4},
                         "5000": {"median": 1.22, "n_lt_1_15": 3}},
       "range_share": 0.905, "rho_range": [0.65, 0.71], "rho_etgpl": [0.55, 0.85]}


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        h.update(f.read().replace(b"\r\n", b"\n"))
    return h.hexdigest()


def stat(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None
    return {"n": len(xs), "median": round(S.median(xs), 4), "min": round(min(xs), 4), "max": round(max(xs), 4)}


def rank(xs):
    o = sorted(range(len(xs)), key=lambda i: xs[i])
    r = [0.0] * len(xs)
    i = 0
    while i < len(o):
        j = i
        while j + 1 < len(o) and xs[o[j + 1]] == xs[o[i]]:
            j += 1
        for k in range(i, j + 1):
            r[o[k]] = (i + j) / 2 + 1
        i = j + 1
    return r


def spearman(x, y):
    if len(x) < 3:
        return None
    rx, ry = rank(x), rank(y)
    mx, my = S.mean(rx), S.mean(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = (sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry)) ** 0.5
    return round(num / den, 4) if den else None


def ustar(u, v, mode="aimd"):
    """U* theo B: mode 'aimd' = t03 dùng bản chạy lại AIMD (U* 429, theo yêu cầu 36a); 'goc' = vòng 2 gốc mọi biến thể."""
    src = u["variants"][v]
    pick = next((x for x in src if "AIMD" in x["source"]), src[0]) if mode == "aimd" else src[0]
    return {b: pick["B"][b]["U"] for b in BS}, pick["source"]


def main():
    P = json.load(open(INP["pilot"], encoding="utf-8"))
    U = json.load(open(INP["ustar"], encoding="utf-8"))
    X = json.load(open(INP["supp32b"], encoding="utf-8"))
    pr = P["per_run"]
    variants = sorted(U["variants"])
    res = {"label": LABEL, "inputs": {k: {"path": os.path.relpath(p, ROOT).replace(os.sep, "/"), "sha256": sha(p)}
                                      for k, p in INP.items()}}
    # (i)
    res["i_ustar_over_V"] = part_i(U, X, pr, variants, "aimd")
    res["i_ustar_over_V_goc"] = part_i(U, X, pr, variants, "goc")
    return finish(res, P, pr, variants)


def part_i(U, X, pr, variants, mode):
    rows, by = [], {b: [] for b in BS}
    for v in variants:
        us, src = ustar(U, v, mode)
        for b in BS[:3]:
            V = X["per_run"][f"{v}/fixed_default"]["at_B"][b][0]
            r = us[b] / V if V else None
            rows.append({"variant": v, "B": b, "opponent": "fixed_default", "U": us[b], "V": V,
                         "ratio": round(r, 4) if r else None, "U_source": src})
            by[b].append(r)
        V = pr[f"{v}/fixed_all"]["macro"]
        r = us["10000"] / V if V else None
        rows.append({"variant": v, "B": "10000", "opponent": "fixed_all", "U": us["10000"], "V": V,
                     "ratio": round(r, 4) if r else None, "U_source": src})
        by["10000"].append(r)
    summ = {}
    for b in BS:
        s = stat(by[b])
        s["n_lt_1_15"] = sum(1 for x in by[b] if x is not None and x < 1.15)
        s["opponent"] = "fixed_all" if b == "10000" else "fixed_default"
        summ[b] = s
    return {"U_mode": mode, "rows": rows, "summary": summ}


def finish(res, P, pr, variants):
    # (ii)
    ii = {}
    for m in FILL_ALL:
        ru = P["ratios_ustar"].get(m) or {}
        ii[m] = {b: stat([x["ratio"] for x in (ru.get(b) or {}).get("per_variant", {}).values()]) for b in BS}
    best = {b: max(FILL5, key=lambda m: (ii[m][b] or {}).get("median", -1)) for b in BS}
    res["ii_V_over_ustar"] = {"per_method": ii, "best_fill_method": {b: {"method": best[b],
                                                                         **(ii[best[b]][b] or {})} for b in BS}}
    # (iii)
    iii = {}
    for m in FILL5:
        iii[m] = {}
        for b in ("1000", "10000"):
            runs = [pr[f"{v}/{m}_B{b}"] for v in variants if f"{v}/{m}_B{b}" in pr]
            rec = lambda r, ts: S.mean(r["per_type"][t]["recall"] for t in ts)  # noqa: E731
            d = {"n_runs": len(runs),
                 "macro": stat([r["macro"] for r in runs]), "micro": stat([r["micro"] for r in runs]),
                 "macro_recomputed": stat([rec(r, TYPES) for r in runs]),
                 "infra": stat([rec(r, INFRA) for r in runs]), "app": stat([rec(r, APP) for r in runs]),
                 "U1": stat([r["U1"] for r in runs]),
                 "precision_11_endpoint": stat([r["per_type"]["endpoint"].get("precision_11") for r in runs]),
                 "leave_one_out": {t: stat([rec(r, [x for x in TYPES if x != t]) for r in runs]) for t in TYPES}}
            iii[m][b] = d
    res["iii_recall_breakdown"] = iii
    # (iv)
    fill_runs = [(k, r) for k, r in pr.items() if r.get("behavior") == "fill" and r.get("valid")]
    tot = rng = 0
    per_b = {b: {"range": [], "etgpl": [], "conns": [], "spent": []} for b in BS}
    for k, r in fill_runs:
        su = ((r.get("sensors") or {}).get("suricata") or {})
        br = su.get("by_rule") or {}
        n_range = sum(n for lab, n in br.items() if "|RANGE " in lab)
        n_et = sum(n for lab, n in br.items() if "|ET " in lab or "|GPL " in lab)
        tot += su.get("total") or 0
        rng += n_range
        b = str(r["B"])
        if b in per_b:
            per_b[b]["range"].append(n_range)
            per_b[b]["etgpl"].append(n_et)
            per_b[b]["conns"].append((r.get("bytes") or {}).get("conns") or 0)
            per_b[b]["spent"].append(r.get("spent") or 0)
    rho = {b: {"n": len(d["range"]),
               "range~conns": spearman(d["range"], d["conns"]), "range~spent": spearman(d["range"], d["spent"]),
               "etgpl~conns": spearman(d["etgpl"], d["conns"]), "etgpl~spent": spearman(d["etgpl"], d["spent"])}
           for b, d in per_b.items()}
    res["iv_suricata"] = {"n_fill_runs": len(fill_runs), "total_alerts": tot, "range_alerts": rng,
                          "range_share": round(rng / tot, 4) if tot else None, "spearman_within_B": rho}
    # đối chiếu số đã đưa vào báo cáo
    dev = []
    for mode_key in ("i_ustar_over_V", "i_ustar_over_V_goc"):
        dev += [f"[U* {res[mode_key]['U_mode']}] " + x for x in _dev_i(res[mode_key]["summary"])]
    res["reference_check"] = {"reference": REF}
    return _end(res, dev)


def _dev_i(summ):
    dev = []
    s10 = summ["10000"]
    for k in ("median", "min", "max"):
        if abs(s10[k] - REF["fixed_all_10000"][k]) > 0.006:
            dev.append(f"fixed_all B=10000 {k}: tính {s10[k]} vs báo cáo {REF['fixed_all_10000'][k]}")
    if s10["n_lt_1_15"] != REF["fixed_all_10000"]["n_lt_1_15"]:
        dev.append(f"fixed_all B=10000 số <1,15: {s10['n_lt_1_15']} vs 8")
    for b, ref in REF["fixed_default"].items():
        if abs(summ[b]["median"] - ref["median"]) > 0.006:
            dev.append(f"fixed_default B={b} trung vị: {summ[b]['median']} vs {ref['median']}")
        if summ[b]["n_lt_1_15"] != ref["n_lt_1_15"]:
            dev.append(f"fixed_default B={b} số <1,15: {summ[b]['n_lt_1_15']} vs {ref['n_lt_1_15']}")
    return dev


def _end(res, dev):
    rho = res["iv_suricata"]["spearman_within_B"]
    if res["iv_suricata"]["range_share"] is not None and round(res["iv_suricata"]["range_share"], 3) != REF["range_share"]:
        dev.append(f"tỉ lệ RANGE: {res['iv_suricata']['range_share']} vs 0,905")
    rr = [rho[b]["range~conns"] for b in BS if rho[b]["range~conns"] is not None]   # báo cáo: range~conns
    ee = [x for b in BS for x in (rho[b]["etgpl~conns"], rho[b]["etgpl~spent"]) if x is not None]
    if rr and (round(min(rr), 2) != REF["rho_range"][0] or round(max(rr), 2) != REF["rho_range"][1]):
        dev.append(f"ρ range~conns: [{min(rr)}, {max(rr)}] vs 0,65–0,71")
    rs = [rho[b]["range~spent"] for b in BS if rho[b]["range~spent"] is not None]
    if rs:
        dev.append(f"GHI CHÚ (không phải lệch): ρ range~spent [{min(rs)}, {max(rs)}] chưa có trong báo cáo")
    if ee and (round(min(ee), 2) != REF["rho_etgpl"][0] or round(max(ee), 2) != REF["rho_etgpl"][1]):
        dev.append(f"ρ ET/GPL: [{min(ee)}, {max(ee)}] vs 0,55–0,85")
    res["reference_check"]["deviations"] = dev
    ST.write_json_atomic(OUT + ".json", res)
    ST.write_text_atomic(OUT + ".md", render(res))
    print(json.dumps({"deviations": dev, "range_share": res["iv_suricata"]["range_share"]}, ensure_ascii=False))


def f(x, nd=2):
    return "—" if x is None else (f"{x:.{nd}f}".replace(".", ","))


def render(r):
    L = [f"# Hệ quả GĐ2 — {r['label']}", "",
         "Đầu vào: " + "; ".join(f"`{v['path']}` sha256 `{v['sha256'][:12]}…`" for v in r["inputs"].values()), "",
         "## (i) U*/V theo B (đối thủ: fixed_default khi B ≤ 5000 [supp32b at_B]; fixed_all khi B = 10000 [pilot]; "
         "U* t03 = bản chạy lại AIMD)", "", "| B | đối thủ | trung vị | min | max | số biến thể < 1,15 |",
         "|---|---|---|---|---|---|"]
    for key, lab in (("i_ustar_over_V", "U* 429 cho t03 (theo yêu cầu 36a)"),
                     ("i_ustar_over_V_goc", "U* vòng 2 gốc mọi biến thể (tái lập số đã đưa vào báo cáo)")):
        L.append(f"| **{lab}** | | | | | |")
        for b, s in r[key]["summary"].items():
            L.append(f"| {b} | {s['opponent']} | {f(s['median'])} | {f(s['min'])} | {f(s['max'])} | "
                     f"{s['n_lt_1_15']}/{s['n']} |")
    L += ["", "Chi tiết (U* 429 cho t03):", "", "| biến thể | B | U* | V | U*/V |", "|---|---|---|---|---|"]
    for x in r["i_ustar_over_V"]["rows"]:
        L.append(f"| {x['variant']} | {x['B']} | {f(x['U'], 4)} | {f(x['V'], 4)} | {f(x['ratio'], 3)} |")
    L += ["", "## (ii) V/U* trung vị theo phương pháp fill", "", "| phương pháp | " + " | ".join(BS) + " |",
          "|---|" + "---|" * len(BS)]
    for m, d in r["ii_V_over_ustar"]["per_method"].items():
        L.append(f"| {m} | " + " | ".join(f((d[b] or {}).get("median"), 3) for b in BS) + " |")
    L.append("")
    L.append("Phương pháp fill tốt nhất (trong 5 phương pháp học/ngẫu nhiên): " + "; ".join(
        f"B={b}: {x['method']} ({f(x.get('median'), 3)})" for b, x in r["ii_V_over_ustar"]["best_fill_method"].items()))
    L += ["", "## (iii) Phân rã recall (trung vị qua 8 biến thể)", "",
          "| phương pháp | B | macro | micro | hạ tầng | ứng dụng | U1 | precision_11 endpoint |",
          "|---|---|---|---|---|---|---|---|"]
    for m, d in r["iii_recall_breakdown"].items():
        for b, x in d.items():
            g = lambda k: f((x[k] or {}).get("median"), 3)  # noqa: E731
            L.append(f"| {m} | {b} | {g('macro')} | {g('micro')} | {g('infra')} | {g('app')} | {g('U1')} | "
                     f"{g('precision_11_endpoint')} |")
    L += ["", "Bỏ-một-loại (macro trên 5 loại còn lại, trung vị):", "", "| phương pháp | B | " + " | ".join(
        f"bỏ {t}" for t in TYPES) + " |", "|---|---|" + "---|" * len(TYPES)]
    for m, d in r["iii_recall_breakdown"].items():
        for b, x in d.items():
            L.append(f"| {m} | {b} | " + " | ".join(f((x['leave_one_out'][t] or {}).get('median'), 3)
                                                    for t in TYPES) + " |")
    s = r["iv_suricata"]
    L += ["", "## (iv) Suricata ở lượt fill", "",
          f"{s['n_fill_runs']} lượt fill hợp lệ; cảnh báo luật RANGE {s['range_alerts']}/{s['total_alerts']} = "
          f"{f(100 * s['range_share'], 1) if s['range_share'] is not None else '—'}%.", "",
          "| B | n | ρ range~conns | ρ range~spent | ρ ET/GPL~conns | ρ ET/GPL~spent |", "|---|---|---|---|---|---|"]
    for b, x in s["spearman_within_B"].items():
        L.append(f"| {b} | {x['n']} | {f(x['range~conns'])} | {f(x['range~spent'])} | {f(x['etgpl~conns'])} | "
                 f"{f(x['etgpl~spent'])} |")
    d = r["reference_check"]["deviations"]
    L += ["", "## Đối chiếu số đã đưa vào báo cáo", ""] + ([f"- LỆCH: {x}" for x in d] if d else
                                                           ["- Không lệch (làm tròn 2 chữ số)."])
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    main()
