"""TASK 30b: cận trên có điều kiện U*(B) (Mệnh đề 2, giả định A1–A3) trên log vòng 2 (tập fact theo lần gọi).

    python scripts/p7_ustar.py --src D:/round2_src [--src429 D:/round2_429_src] [--pilot exports/p7/pilot_summary.json]
        -> exports/p7/ustar.{md,json}

Phương pháp (offline, KHÔNG chạy lab, KHÔNG đổi bộ chấm):
- Lần gọi e = một bản ghi lib_log.jsonl có decision "ok"; c(e) = "actual" (đơn vị ngân sách Gateway).
- Φ(e) = observed_facts của bản ghi đó ∩ fact attacker được chấm (attacker_facts.json, đã qua bộ phân loại Q1; attrs lấy
  từ đó). Mục GT e phủ = score.match(GT v3 chấm được, Φ(e)) — bộ khớp so TỪNG fact riêng với GT nên phủ của tập lần gọi =
  hợp phủ từng lần gọi. Kiểm: hợp trên mọi lần gọi = mục GT run đầy đủ khớp (ghi "union_check").
- U*(B) = max Σ_i w_i y_i, y_i ≤ Σ_{e∋i} x_e, Σ c(e) x_e ≤ B, x ∈ {0,1}, y ∈ [0,1], w_i = 1/(K_eff·|GT_k(i)|)
  (budgeted maximum coverage; bỏ ràng buộc DAG -> chỉ làm cận lỏng hơn). Giải ILP chính xác bằng HiGHS
  (scipy.optimize.milp, mip_rel_gap = 0); báo kèm nới lỏng LP (cận trên luôn hợp lệ) và khoảng cách tối ưu MILP.
  Giá trị báo cáo = cận trên hợp lệ = dual bound của MILP (= tối ưu khi gap = 0).
- t03: báo cả log vòng 2 gốc (429 nặng) và log chạy lại sau AIMD (TASK 28) nếu có --src429.
"""
import argparse
import json
import os
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from reconf.lib import score as SC, storage as ST  # noqa: E402
from v2 import generate as gen  # noqa: E402
import gt_v3_21d as D21  # noqa: E402

VARIANTS = ["t01-s1", "t01-s2", "t02-s1", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2"]
B_GRID = [1000, 2500, 5000, 10000]
OUT = os.path.join(ROOT, "exports", "p7", "ustar")
TYPES = SC.TYPES

A1_KNOWN = [
    {"id": "trunc", "what": "Phản hồi bị cắt cụt (listing Juice Shop; sửa bằng short-body retry, vẫn là nguồn bất định "
     "được miễn ở hiệu chuẩn: juice_truncated_listing)", "effect": "Φ(e) phụ thuộc lần chạy"},
    {"id": "nuclei_parallel", "what": "Nuclei chạy song song payload; thứ tự/thời điểm phản hồi khác nhau giữa các lần",
     "effect": "Φ(e) và c(e) có thể khác"},
    {"id": "rate_429", "what": "Giới hạn tốc độ phía phòng thủ (t03: 60/120/300 req/phút/client) -> 429 phụ thuộc "
     "lịch sử request; AIMD theo origin (TASK 28) mang tốc độ qua các hành động", "effect":
     "Φ(e) và c(e) phụ thuộc thứ tự thực thi (vi phạm A1 nặng nhất; t03 gốc 27 740 / 44 454 lần 429)"},
    {"id": "lazy_chunks", "what": "Chunk JS tải lười: đường dẫn chỉ lộ khi chunk được lấy ở lần gọi js trước đó",
     "effect": "tập lần gọi khả dụng phụ thuộc thứ tự (A2), Φ của js_link_extract phụ thuộc phiên"},
    {"id": "retry_cost", "what": "Thử lại (short-body, 429 Retry-After) làm c(e) thực khác giữa các lần gọi giống nhau",
     "effect": "c(e) không tất định"},
]


def _j(p):
    return json.load(open(p, encoding="utf-8"))


def _unslot(man):
    slot = int(man.get("slot") or 0)
    if not slot:
        return lambda x: x
    from reconf.lib.slot import Slot
    sl = Slot(slot)
    return sl.unmap_ip


def calls_of(v, edir, base):
    """-> (items {id: weight}, calls [(i, action, target, cost, frozenset items)], info)."""
    tid, seed = v.split("-s")
    m = gen.resolve(tid, int(seed))
    gt3, _ = D21.load_v3(base, v)
    assert gen.manifest_hash(m) == gt3["manifest_sha256"], v
    g3, neu = D21.scorer_gt(gt3, m)
    man = _j(os.path.join(edir, "run_manifest.json"))
    um = _unslot(man)
    facts = _j(os.path.join(edir, "attacker_facts.json"))
    fd = {(f["type"], um(f["value"])): {"attrs": f.get("attrs") or {}} for f in facts}
    full_r, full_hits, by_type = SC.recall(g3, fd, neutral=neu)
    totals = {t: len(by_type[t]) for t in TYPES}
    eff = [t for t in TYPES if totals[t]]
    w = {(t, g): 1.0 / (len(eff) * totals[t]) for t in eff for g in by_type[t]}
    # phủ của từng fact (bộ khớp theo fact) -> cache
    cover = defaultdict(set)                             # match một lần, đảo: (loại, giá trị attacker) -> mục GT
    for t in TYPES:
        for g, vs in full_hits[t].items():
            for val in vs:
                cover[(t, val)].add((t, g))
    cover = {k: frozenset(s) for k, s in cover.items()}
    calls, spent, n_log, n_ok = [], 0, 0, 0
    for line in open(os.path.join(edir, "lib_log.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        n_log += 1
        if r.get("decision") != "ok":
            continue
        n_ok += 1
        c = int(r.get("actual") or 0) + int(r.get("env_retry_cost") or 0)
        spent += c
        its = set()
        for t, val in r.get("observed_facts") or []:
            its |= cover.get((t, um(val)), frozenset())
        calls.append((r.get("i"), r["action"], r.get("target"), c, frozenset(its)))
    union = set().union(*[c[4] for c in calls]) if calls else set()
    full = {(t, g) for t in TYPES for g, vs in full_hits[t].items() if vs}
    info = {"macro_full": full_r["macro"], "K_eff": len(eff), "totals": totals, "n_log": n_log, "n_calls_ok": n_ok,
            "C_sum": spent, "union_check": {"union_items": len(union), "full_items": len(full),
                                            "missing_from_union": sorted(f"{t}|{g}" for t, g in full - union)[:20],
                                            "extra_in_union": len(union - full)},
            "macro_union": round(sum(w[i] for i in union if i in w), 4)}
    return w, calls, info


def solve(w, calls, B):
    import numpy as np
    from scipy.optimize import milp, LinearConstraint, Bounds
    from scipy.sparse import lil_matrix
    # chỉ giữ lần gọi phủ >=1 mục và c(e) <= B; lần gọi chi phí 0 có phủ -> luôn chọn được
    cs = [c for c in calls if c[4] and c[3] <= B]
    items = sorted({i for c in cs for i in c[4] if i in w})
    if not items:
        return {"U": 0.0, "lp": 0.0, "gap": 0.0, "n_calls": 0, "n_items": 0, "chosen": []}
    ix = {i: k for k, i in enumerate(items)}
    ne, ni = len(cs), len(items)
    n = ne + ni
    obj = np.zeros(n)
    for i, k in ix.items():
        obj[ne + k] = -w[i]
    A = lil_matrix((ni + 1, n))
    for e, c in enumerate(cs):
        A[ni, e] = c[3]
        for i in c[4]:
            if i in ix:
                A[ix[i], e] = -1.0
    for k in range(ni):
        A[k, ne + k] = 1.0
    lo = np.full(ni + 1, -np.inf)
    hi = np.zeros(ni + 1)
    hi[ni] = B
    cons = LinearConstraint(A.tocsr(), lo, hi)
    bounds = Bounds(np.zeros(n), np.ones(n))
    integ = np.concatenate([np.ones(ne), np.zeros(ni)])
    lp = milp(obj, constraints=cons, bounds=bounds, integrality=np.zeros(n))
    mi = milp(obj, constraints=cons, bounds=bounds, integrality=integ,
              options={"mip_rel_gap": 0.0, "time_limit": 600, "disp": False})
    val = -mi.fun if mi.x is not None else None
    dual = getattr(mi, "mip_dual_bound", None)
    dual = -dual if dual is not None else val
    gap = getattr(mi, "mip_gap", None)
    chosen = [cs[e] for e in range(ne) if mi.x is not None and mi.x[e] > 0.5]
    return {"U_primal": round(val, 4) if val is not None else None, "U": round(dual, 4) if dual is not None else None,
            "lp": round(-lp.fun, 4), "gap": gap, "status": mi.message, "n_calls": ne, "n_items": ni,
            "cost_used": sum(c[3] for c in chosen),
            "chosen": [{"i": c[0], "action": c[1], "target": c[2], "cost": c[3], "n_items": len(c[4])} for c in chosen]}


def run_variant(v, edir, base, label):
    w, calls, info = calls_of(v, edir, base)
    out = {"source": label, "edir": edir.replace(os.sep, "/"), **info, "B": {}}
    for B in B_GRID:
        s = solve(w, calls, B)
        out["B"][str(B)] = s
        print(v, label, B, s["U"], "lp", s["lp"], "gap", s["gap"], flush=True)
    out["U_inf"] = info["macro_union"]
    return out


def pilot_values(path):
    if not path or not os.path.exists(path):
        return {}
    p = _j(path)
    out = defaultdict(dict)
    for v, x in (p.get("variants") or {}).items():
        for pol in ("oracle_fixed", "best_fixed_dev"):
            for B in B_GRID:
                c = (x.get(pol) or {}).get(str(B)) or {}
                # TASK 31: giá trị báo cáo theo đặc tả (#6: oracle_fixed = max(run, bfd_fill, fixed_all)); giữ run thuần
                out[v][(pol, B)] = c.get("macro_spec", c.get("macro"))
                out[v][(pol + ":run", B)] = c.get("macro_run", c.get("macro"))
    return out


def _f(x):
    return "NA" if x is None else f"{x:.4f}".replace(".", ",")


def render(res):
    L = ["# Cận trên có điều kiện U*(B) — Mệnh đề 2 (TASK 30b)", "",
         "Nguồn: log vòng 2 (lib_log.jsonl, observed_facts theo lần gọi), GT v3 chấm được (gt_v3_final + routing + neutral "
         "như 21d), bộ khớp chung score.match. Giải: ILP chính xác (HiGHS, mip_rel_gap = 0) cho bài toán phủ có ràng "
         "buộc ngân sách, bỏ ràng buộc DAG (cận chỉ lỏng hơn); kèm nới lỏng LP. Giá trị U* là cận trên hợp lệ (dual bound "
         "MILP; = tối ưu khi khoảng cách = 0). U*(∞) = macro của hợp mọi lần gọi = độ phủ thư viện vòng 2.", "",
         "**Điều kiện:** chỉ là cận trên dưới A1–A3. A1 bị vi phạm đã biết (dưới đây); A2 không kiểm được trực tiếp. "
         "Không dùng làm bằng chứng hiệu quả phương pháp.", "",
         "| biến thể | nguồn log | " + " | ".join(f"U*({B})" for B in B_GRID) + " | U*(∞) | khoảng cách MILP max |",
         "|---|---|" + "---|" * (len(B_GRID) + 2)]
    for v, rows in res["variants"].items():
        for x in rows:
            gaps = [x["B"][str(B)]["gap"] for B in B_GRID if x["B"][str(B)].get("gap") is not None]
            L.append(f"| {v} | {x['source']} | " + " | ".join(_f(x["B"][str(B)]["U"]) for B in B_GRID)
                     + f" | {_f(x['U_inf'])} | {max(gaps) if gaps else 'NA'} |")
    L += ["", "## So với V_B(oracle_fixed), V_B(best_fixed_dev) (từ 30a)", ""]
    if not res.get("pilot_ok"):
        L.append("_Chưa có: pilot P7 chưa chấm xong (30a). Cột V_B và tỉ số sẽ điền khi chạy lại script với --pilot._")
    L += ["V_B(oracle_fixed) = giá trị báo cáo theo đặc tả (notes/baselines_spec.md #6: max(run, best_fixed_dev_fill, "
          "fixed_all); TASK 31). Cột \"run thuần\" giữ để đối chiếu. U* theo log AIMD cho t03 (cùng thư viện với pilot).", "",
          "| biến thể | B | U* | V_B(oracle_fixed) đặc tả | V_B(oracle_fixed) run thuần | V_B(best_fixed_dev) | "
          "Δ* = U* − V(bfd) | U*/V(bfd) | V(of)/U* | V(of run)/U* | V(bfd)/U* |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for v, x in res["ratios"].items():
        for B in B_GRID:
            r = x[str(B)]
            L.append(f"| {v} | {B} | {_f(r['U'])} | {_f(r['V_oracle_fixed'])} | {_f(r.get('V_oracle_fixed_run'))} | "
                     f"{_f(r['V_best_fixed_dev'])} | {_f(r['delta_star'])} | {_f(r['U_over_bfd'])} | {_f(r['of_over_U'])} | "
                     f"{_f(r.get('of_run_over_U'))} | {_f(r['bfd_over_U'])} |")
    L += ["", "## Kiểm hợp phủ theo lần gọi = phủ run đầy đủ", "",
          "| biến thể | nguồn | lần gọi ok | mục hợp | mục run | thiếu | thừa | macro run | macro hợp |",
          "|---|---|---|---|---|---|---|---|---|"]
    for v, rows in res["variants"].items():
        for x in rows:
            u = x["union_check"]
            L.append(f"| {v} | {x['source']} | {x['n_calls_ok']} | {u['union_items']} | {u['full_items']} | "
                     f"{len(u['missing_from_union'])} | {u['extra_in_union']} | {_f(x['macro_full'])} | {_f(x['macro_union'])} |")
    L += ["", "## Vi phạm A1 đã biết", ""] + [f"- **{a['id']}**: {a['what']} — {a['effect']}." for a in res["a1_known"]]
    L += ["", "## Phương pháp giải", "", res["method"], ""]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--src429", default=None)
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--pilot", default=os.path.join(ROOT, "exports", "p7", "pilot_summary.json"))
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--variants", default=",".join(VARIANTS))
    ap.add_argument("--cache", default=None, help="json kết quả từng biến thể đã giải (bỏ qua giải lại)")
    a = ap.parse_args(argv)
    res = {"B_grid": B_GRID, "variants": {}, "a1_known": A1_KNOWN,
           "method": "ILP chính xác (scipy.optimize.milp / HiGHS, mip_rel_gap=0, time_limit 600 s/bài); biến x_e nhị phân "
                     "cho lần gọi có phủ ≥1 mục GT và c(e) ≤ B, biến y_i liên tục ∈ [0,1] cho mục GT; LP relaxation báo "
                     "kèm. Lần gọi có decision ≠ ok bị bỏ (không sinh fact). c(e) = actual + env_retry_cost."}
    cache = _j(a.cache)["variants"] if a.cache and os.path.exists(a.cache) else {}
    for v in VARIANTS:
        if v not in a.variants.split(","):
            if v in cache:
                res["variants"][v] = cache[v]
            continue
        rows = [run_variant(v, os.path.join(a.src, v, "export"), a.v3, "vòng 2 gốc")]
        if a.src429 and os.path.isdir(os.path.join(a.src429, v, "export")):
            rows.append(run_variant(v, os.path.join(a.src429, v, "export"), a.v3, "vòng 2 chạy lại AIMD"))
        res["variants"][v] = rows
    pv = pilot_values(a.pilot)
    res["pilot_ok"] = bool(pv)
    res["ratios"] = {}
    for v, rows in res["variants"].items():
        x = rows[-1]                                       # t03: mẫu số theo log AIMD (cùng thư viện với pilot)
        res["ratios"][v] = {}
        for B in B_GRID:
            U = x["B"][str(B)]["U"]
            of, bfd = pv.get(v, {}).get(("oracle_fixed", B)), pv.get(v, {}).get(("best_fixed_dev", B))
            ofr = pv.get(v, {}).get(("oracle_fixed:run", B))
            res["ratios"][v][str(B)] = {
                "U": U, "U_source": x["source"], "V_oracle_fixed": of, "V_oracle_fixed_run": ofr,
                "V_best_fixed_dev": bfd, "of_run_over_U": round(ofr / U, 4) if ofr is not None and U else None,
                "delta_star": round(U - bfd, 4) if None not in (U, bfd) else None,
                "U_over_bfd": round(U / bfd, 4) if U is not None and bfd else None,
                "of_over_U": round(of / U, 4) if of is not None and U else None,
                "bfd_over_U": round(bfd / U, 4) if bfd is not None and U else None}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    ST.write_json_atomic(a.out + ".json", res)
    ST.write_text_atomic(a.out + ".md", render(res))


if __name__ == "__main__":
    main()
