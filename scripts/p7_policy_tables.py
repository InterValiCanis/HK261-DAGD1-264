"""Dung bang / chuoi cho baseline can du lieu dev (notes/baselines_spec.md) tu log CHAY HET THU VIEN (do tran).

    python scripts/p7_policy_tables.py [--round DIR]   -> exports/p7/policy_tables.json (+ .md)

Nguon: exports/p4/<bien the>/{lib_log.jsonl, attacker_facts.json, gt.json} (mac dinh; vong 1: --round <thu muc>).
  greedy_static (#8) : Y[a] = trung binh |fact moi| moi lan chay a (QUAN SAT DUOC, khong GT), LOTO theo topology.
  ucb (#10)          : r_max = max |fact moi| / chi phi thuc tren moi lan chay (LOTO).
  best_fixed_dev (#3): thu tu kieu action theo loi ich bien macro-recall (GT DEV) / chi phi, LOTO; bo action loi ich 0.
  oracle_fixed (#6)  : nhu #3 nhung tren GT CUA CHINH bien the (trong mau, can tren).
  dp_privileged (#12): knapsack 0/1 tren cac lan chay (a, t) cua chinh bien the, gia tri = loi ich bien macro-recall
                       (GT), trong luong = c_max; moi B trong luoi.
Loi ich bien: fact cua attacker (attacker_facts.json, truong step = lan chay DAU TIEN tim ra) khop muc GT qua bo cham;
muc GT duoc gan cho lan chay som nhat cham toi no. macro gain = sum_k (TP moi_k / |GT_k|) / K_eff.
linucb_cost_only (#11): GD1 KHOI DONG LANH (prior rong) - log khong luu dac trung trang thai luc quyet dinh.
"""
import argparse
import json
import os
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

from reconf.lib import library as L, score as SC  # noqa: E402

VARIANTS = ["t01-s1", "t01-s2", "t02-s1", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2"]
B_GRID = (1000, 2500, 5000, 10000)
OUT = os.path.join(ROOT, "exports", "p7", "policy_tables")


def load(base, v):
    d = os.path.join(base, v)
    rows = [json.loads(x) for x in open(os.path.join(d, "lib_log.jsonl"), encoding="utf-8")]
    facts = json.load(open(os.path.join(d, "attacker_facts.json"), encoding="utf-8"))
    gt = json.load(open(os.path.join(d, "gt.json"), encoding="utf-8"))
    return [r for r in rows if r.get("decision") == "ok"], facts, gt


def gains(rows, facts, gt):
    """{i: macro gain} cua tung lan chay (GT) + {i: so fact moi quan sat duoc}."""
    fd = {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in facts}
    hits, by_type = SC.match(gt, fd)
    size = {t: len(by_type[t]) for t in SC.TYPES}
    keff = sum(1 for t in SC.TYPES if size[t])
    step_of = {(f["type"], f["value"]): f.get("step", 0) for f in facts}
    first = {}
    for t in SC.TYPES:
        for gv, avs in hits[t].items():
            if avs:
                first[(t, gv)] = min(step_of.get((t, a), 10 ** 9) for a in avs)
    g = defaultdict(float)
    for (t, _), s in first.items():
        g[s] += 1.0 / size[t] / keff
    return dict(g)


def per_action(rows, gain):
    num, cost, n, nf = defaultdict(float), defaultdict(float), defaultdict(int), defaultdict(int)
    for r in rows:
        a = r["action"]
        num[a] += gain.get(r["i"], 0.0)
        cost[a] += max(1, r.get("actual") or 0)
        n[a] += 1
        nf[a] += len(r.get("new_facts") or [])
    return num, cost, n, nf


def order_by_ratio(stats):
    """stats: [(num, cost)] theo action, gop nhieu bien the: ti so trung binh -> thu tu; bo action loi ich 0."""
    ratio = {a: sum(x[0] / x[1] for x in v) / len(v) for a, v in stats.items() if v}
    return [a for a in sorted(ratio, key=lambda a: (-ratio[a], L.NUM[a])) if ratio[a] > 0]


def knapsack(items, cap):
    """0/1 knapsack (trong so nguyen). items: [(id, w, v)] -> tap id toi uu."""
    best = [0.0] * (cap + 1)
    take = [[] for _ in range(cap + 1)]
    for iid, w, v in items:
        if v <= 0 or w > cap:
            continue
        for c in range(cap, w - 1, -1):
            if best[c - w] + v > best[c]:
                best[c] = best[c - w] + v
                take[c] = take[c - w] + [iid]
    c = max(range(cap + 1), key=lambda x: best[x])
    return take[c], best[c]


def main(base):
    data = {}
    for v in VARIANTS:
        if os.path.exists(os.path.join(base, v, "lib_log.jsonl")):
            rows, facts, gt = load(base, v)
            g = gains(rows, facts, gt)
            data[v] = {"rows": rows, "gain": g, "pa": per_action(rows, g)}
    topo = lambda v: v.split("-")[0]  # noqa: E731
    out = {"source": os.path.relpath(base, ROOT).replace("\\", "/"), "variants": sorted(data), "loto": {}, "all": {},
           "oracle_fixed": {}, "dp_privileged": {}, "linucb_prior": "cold_start_gd1"}

    def tables(vs):
        Y, Ycnt, rmax, stats = defaultdict(float), defaultdict(int), 0.0, defaultdict(list)
        for v in vs:
            num, cost, n, nf = data[v]["pa"]
            for a in n:
                Y[a] += nf[a]
                Ycnt[a] += n[a]
                stats[a].append((num[a], cost[a]))
            for r in data[v]["rows"]:
                rmax = max(rmax, len(r.get("new_facts") or []) / max(1, r.get("actual") or 0))
        return {"greedy_static_Y": {a: round(Y[a] / Ycnt[a], 6) for a in sorted(Y, key=L.NUM.get)},
                "ucb_r_max": round(rmax, 6), "best_fixed_dev_order": order_by_ratio(stats)}
    for t in sorted({topo(v) for v in data}):
        out["loto"][t] = tables([v for v in data if topo(v) != t])
    out["all"] = tables(list(data))
    for v, d in data.items():
        num, cost, n, _ = d["pa"]
        out["oracle_fixed"][v] = order_by_ratio({a: [(num[a], cost[a])] for a in n})
        items = [(r["i"], int(r.get("c_max") or 1), d["gain"].get(r["i"], 0.0)) for r in d["rows"]]
        by_i = {r["i"]: (r["action"], r["target"]) for r in d["rows"]}
        out["dp_privileged"][v] = {}
        for b in B_GRID:
            ids, val = knapsack(items, b)
            out["dp_privileged"][v][str(b)] = {"items": [list(by_i[i]) for i in sorted(ids)], "macro_gain": round(val, 6)}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    tmp = OUT + ".json.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=1)
    os.replace(tmp, OUT + ".json")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--round", default=os.path.join(ROOT, "exports", "p4"))
    a = ap.parse_args()
    o = main(a.round)
    for t, x in o["loto"].items():
        print(t, "best_fixed_dev:", x["best_fixed_dev_order"][:8], "r_max", x["ucb_r_max"])
    for v, x in o["dp_privileged"].items():
        print(v, {b: (len(y["items"]), y["macro_gain"]) for b, y in x.items()})
