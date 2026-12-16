"""Recall micro của 32c B=1000 (10 hạt giống), tính lại từ attacker_facts.json đã lưu. OFFLINE. Bổ sung sau pilot, đã xem dữ liệu.

Chỉ ghi kết quả khi macro từng lượt và băm nối đầu vào trùng exports/p7/supp32c_b1000_seeds.json (cùng thứ tự đọc với scripts/t37_seeds.py).

    python scripts/t38_b1000_micro.py --pilot <runs> ... --supp <runs> ..."""
import argparse
import glob
import hashlib
import json
import os
import statistics as st
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts")]
import t37_seeds as T  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

PD = os.path.join(ROOT, "exports", "p7")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--pilot", nargs="+", required=True)
    ap.add_argument("--supp", nargs="+", required=True)
    a = ap.parse_args(argv)
    old = json.load(open(os.path.join(PD, "supp32c_b1000_seeds.json"), encoding="utf-8"))
    gtc = {}
    for v in T.V:
        t, s = v.split("-s")
        gtc[v] = T.D21.scorer_gt(T.D21.load_v3(os.path.join(ROOT, "exports", "gt_v3", "may-nha"), v)[0], T.gen.resolve(t, int(s)))
    h = hashlib.sha256()

    def get(roots, v, name, score=True):
        hit = [p for r in roots for p in glob.glob(os.path.join(r, v, name)) if os.path.exists(os.path.join(p, "attacker_facts.json"))]
        assert len(hit) == 1, (v, name, hit)
        b = open(os.path.join(hit[0], "attacker_facts.json"), "rb").read()
        h.update(b)
        if not score:
            return None
        g, neu = gtc[v]
        r = T.SC.recall(g, {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in json.loads(b)}, neutral=neu)[0]
        return r["macro"], r["micro"]
    by, res = {}, {"label": "bổ sung sau pilot, đã xem dữ liệu", "B": 1000, "micro": {}}
    for p in ("eps_greedy", "random_fill"):
        tab = {v: [get(a.pilot, v, f"{p}_B1000")] + [get(a.supp, v, f"{p}_B1000_k{k}") for k in range(1, 10)] for v in T.V}
        assert all(abs(tab[v][k][0] - old["policies"][p][v][k]) < 1e-9 for v in T.V for k in range(10)), "macro lệch bản đã commit"
        x = by[p] = [st.mean(tab[v][k][1] for v in T.V) for k in range(10)]
        res["micro"][p] = {"by_k": [round(y, 4) for y in x], "k0": round(x[0], 4), "mean": round(st.mean(x), 4), "sd": round(st.stdev(x), 4),
                           "ci95_boot": T.boot(x), "min": round(min(x), 4), "max": round(max(x), 4)}
    for v in T.V:
        get(a.pilot, v, "best_fixed_dev_fill_B1000", False)
        for r in (1, 2):
            get(a.supp, v, f"best_fixed_dev_fill_B1000_r{r}", False)
    assert h.hexdigest() == old["facts_sha256_concat"], "băm đầu vào lệch"
    d = [x - y for x, y in zip(by["eps_greedy"], by["random_fill"])]
    res["eps_minus_random"] = {"mean": round(st.mean(d), 4), "ci95_boot": T.boot(d), "positive": sum(x > 0 for x in d)}
    res["facts_sha256_concat"] = h.hexdigest()
    ST.write_json_atomic(os.path.join(PD, "supp32c_b1000_micro.json"), res)
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
