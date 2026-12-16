"""Hang doi supp32r (SV duyet 17/12, bo sung sau pilot): them 1 luot tat dinh (_r4) de moi cau hinh co >= 3 luot.
6 phuong phap do rieng x B=2500/5000/10000 x 8 bien the + passive_only x 8 = 152. Cung ma 9f651de, --measure nhu 32d/supp32m.
Moi bien the tren MOT may. python scripts/supp32r_queue.py -> queues/supp32r/<may>.yaml"""
import os

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMIT = "9f651de44a8cbd996ff0552a2cdc7fb70364b9c0"
FILL = ("greedy_static", "ucb", "linucb_cost_only", "best_fixed_dev_fill", "oracle_fixed", "dp_privileged")
PLAN = {"azure": ("t02-s1", "t03-s1"), "azure2": ("t02-s2", "t04-s1", "t04-s2"), "azure3": ("t03-s2",), "azure4": ("t01-s1", "t01-s2")}


def jobs(v):
    t, s = v.split("-s")
    assert t in ("t01", "t02", "t03", "t04") and s in ("1", "2"), v
    for p, b in [("passive_only", None)] + [(p, b) for b in (2500, 5000, 10000) for p in FILL]:
        yield {"id": f"{v}/{p}{f'_B{b}' if b else ''}_r4", "variant": v, "policy": p, "B": b or 10000,
               "argv": ["scripts/p7_run.py", p, f"{t}:{s}", *(["--B", str(b)] if b else []), "--rep", "4", "--measure"]}


if __name__ == "__main__":
    out = os.path.join(ROOT, "queues", "supp32r")
    os.makedirs(out, exist_ok=True)
    ids = []
    for m, vs in PLAN.items():
        js = [j for v in vs for j in jobs(v)]
        ids += [j["id"] for j in js]
        with open(os.path.join(out, f"{m}.yaml"), "w", encoding="utf-8", newline="\n") as fh:
            yaml.safe_dump({"round": "supp32r", "machine": m, "commit": COMMIT, "policies": ["p7"], "jobs": js}, fh, sort_keys=False)
        print(m, len(js))
    assert len(ids) == len(set(ids)) == 152
