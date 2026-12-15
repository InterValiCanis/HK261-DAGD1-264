"""TASK 37a mục 6 — 32c B=1000: đối chiếu hạt giống (k = 1..9 bổ sung, k = 0 là lượt pilot) cho eps_greedy, random_fill; và
best_fixed_dev_fill so với best_fixed_dev ở 32d. OFFLINE; chấm bằng GT v3 + cùng bộ chấm Q1 như pilot. Nhãn: bổ sung sau pilot, đã xem dữ liệu.

    python scripts/t37_seeds.py --pilot <runs> ... --supp <runs> ... -> exports/p7/supp32c_b1000_seeds.{md,json}
"""
import argparse
import glob
import hashlib
import json
import os
import random
import re
import statistics as st
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import gt_v3_21d as D21  # noqa: E402
from reconf.lib import score as SC  # noqa: E402
from v2 import generate as gen  # noqa: E402

V = D21.VARIANTS
OUT = os.path.join(ROOT, "exports", "p7", "supp32c_b1000_seeds")


def macro(d, gtc):
    v = os.path.basename(os.path.dirname(d))
    fs = json.load(open(os.path.join(d, "attacker_facts.json"), encoding="utf-8"))
    g3, neu = gtc[v]
    return SC.recall(g3, {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in fs}, neutral=neu)[0]["macro"]


def boot(x, n=10000):
    r = random.Random(0)
    m = sorted(st.mean(r.choices(x, k=len(x))) for _ in range(n))
    return [round(m[int(0.025 * n)], 4), round(m[int(0.975 * n) - 1], 4)]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--pilot", nargs="+", required=True)
    ap.add_argument("--supp", nargs="+", required=True)
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    a = ap.parse_args(argv)
    gtc = {}
    for v in V:
        tid, s = v.split("-s")
        gtc[v] = D21.scorer_gt(D21.load_v3(a.v3, v)[0], gen.resolve(tid, int(s)))
    h = hashlib.sha256()

    def find(roots, v, name):
        hit = [p for r in roots for p in glob.glob(os.path.join(r, v, name)) if os.path.exists(os.path.join(p, "attacker_facts.json"))]
        assert len(hit) == 1, (v, name, hit)
        h.update(open(os.path.join(hit[0], "attacker_facts.json"), "rb").read())
        return macro(hit[0], gtc)
    ps = json.load(open(os.path.join(ROOT, "exports", "p7", "pilot_summary.json"), encoding="utf-8"))["per_run"]
    res = {"label": "bo sung sau pilot, da xem du lieu", "policies": {}}
    for p in ("eps_greedy", "random_fill"):
        tab = {v: [find(a.pilot, v, f"{p}_B1000")] + [find(a.supp, v, f"{p}_B1000_k{k}") for k in range(1, 10)] for v in V}
        res["policies"][p] = tab
    assert ps
    sm = {}
    for p, tab in res["policies"].items():
        byk = [st.mean(tab[v][k] for v in V) for k in range(10)]
        sm[p] = {"mean_over_variants_by_k": [round(x, 4) for x in byk], "pilot_k0": round(byk[0], 4),
                 "mean_k0_9": round(st.mean(byk), 4), "sd_k0_9": round(st.stdev(byk), 4), "min": round(min(byk), 4),
                 "max": round(max(byk), 4), "ci95_boot": boot(byk), "rank_k0": 1 + sum(x < byk[0] for x in byk),
                 "per_variant": {v: {"k0": round(tab[v][0], 4), "mean": round(st.mean(tab[v]), 4), "sd": round(st.stdev(tab[v]), 4),
                                     "min": round(min(tab[v]), 4), "max": round(max(tab[v]), 4)} for v in V}}
    d = [x - y for x, y in zip((st.mean(res["policies"]["eps_greedy"][v][k] for v in V) for k in range(10)),
                               (st.mean(res["policies"]["random_fill"][v][k] for v in V) for k in range(10)))]
    res["summary"], res["eps_minus_random"] = sm, {"by_k": [round(x, 4) for x in d], "mean": round(st.mean(d), 4), "ci95_boot": boot(d),
                                                  "positive": sum(x > 0 for x in d)}
    # 32d: best_fixed_dev_fill (B=1000) so với best_fixed_dev cắt ở B=1000 (mục cuts của lượt)
    cmpf = {}
    for v in V:
        x = {"fill_pilot": find(a.pilot, v, "best_fixed_dev_fill_B1000")}
        for r in (1, 2):
            x[f"fill_r{r}"] = find(a.supp, v, f"best_fixed_dev_fill_B1000_r{r}")
        cmpf[v] = {k: round(y, 4) for k, y in x.items()}
    res["best_fixed_dev_fill_b1000"] = cmpf
    res["facts_sha256_concat"] = h.hexdigest()
    md = ["# 32c B=1000: đối chiếu hạt giống (eps_greedy, random_fill)", "",
          "**Bổ sung sau pilot, đã xem dữ liệu.** Recall macro theo GT v3, trung bình 8 biến thể dev; k = 0 là lượt pilot, k = 1–9 chạy thêm.",
          "Khoảng tin cậy: bootstrap 10 000 lần trên 10 hạt giống (biến thể giữ cố định).", "",
          "| Phương pháp | pilot (k=0) | trung bình 10 hạt giống | SD | nhỏ nhất–lớn nhất | KTC 95 % | thứ hạng của k=0 (1 = thấp nhất) |",
          "|---|---:|---:|---:|---|---|---:|"]
    for p, x in sm.items():
        md.append(f"| {p} | {x['pilot_k0']:.4f} | {x['mean_k0_9']:.4f} | {x['sd_k0_9']:.4f} | {x['min']:.4f}–{x['max']:.4f} | "
                  f"{x['ci95_boot'][0]:.4f}–{x['ci95_boot'][1]:.4f} | {x['rank_k0']}/10 |")
    e = res["eps_minus_random"]
    md += ["", f"eps_greedy − random_fill, ghép theo k: trung bình {e['mean']:+.4f}, KTC 95 % {e['ci95_boot'][0]:+.4f} đến "
           f"{e['ci95_boot'][1]:+.4f}; dương ở {e['positive']}/10 hạt giống.", "", "## Theo biến thể", "",
           "| Biến thể | " + " | ".join(f"{p}: k0 / TB ± SD (min–max)" for p in sm) + " |", "|---|" + "---|" * len(sm)]
    for v in V:
        md.append(f"| {v} | " + " | ".join("{k0:.4f} / {mean:.4f} ± {sd:.4f} ({min:.4f}–{max:.4f})".format(**sm[p]["per_variant"][v])
                                          for p in sm) + " |")
    md += ["", f"Đầu vào: attacker_facts.json của các lượt, băm nối sha256 {res['facts_sha256_concat']}.", ""]
    for ext, t in (("json", json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True)), ("md", "\n".join(md))):
        with open(f"{OUT}.{ext}.tmp", "w", encoding="utf-8", newline="\n") as fh:
            fh.write(t)
        os.replace(f"{OUT}.{ext}.tmp", f"{OUT}.{ext}")
    print(f"{OUT}.md")


if __name__ == "__main__":
    main()
