"""TASK 43: so hai ket qua dung GT v3. CHI in so dem va co/khong trung (khong in duong dan) tru khi --dev.

    python scripts/t43_compare.py keys <dir> [<dir> ...]            # final_key theo bien the x lan x may; trung nhau?
    python scripts/t43_compare.py neutral <dir>                     # ti le trung tinh theo ung dung (cung cach dem RESULT 15/12)
    python scripts/t43_compare.py dev <moi/run1> <khoa/run1>        # do nhay dev: tang cu -> tang moi (DA xem du lieu)
"""
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]


def _load(p):
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def runs(base):
    for v in sorted(os.listdir(base)):
        d = os.path.join(base, v)
        if "-s" in v and os.path.isdir(d):
            for r in sorted(os.listdir(d)):
                if os.path.exists(os.path.join(d, r, "gt_v3_final.json")):
                    yield v, r, os.path.join(d, r)


def neutral_table(final):
    """{app: {tiers..., total, neutral, rate}}; neutral = undetermined + neutral (route co the hien ma khong phan dinh duoc)."""
    out = {}
    for a, t in sorted(final["tiers_per_app"].items()):
        tot = sum(t.values())
        n = t.get("undetermined", 0) + t.get("neutral", 0)
        out[a] = dict(t, total=tot, neutral_all=n, rate=round(n / tot, 4) if tot else None)
    return out


def main(argv):
    import gt_v3_apply as AP
    mode, rest = argv[0], argv[1:]
    if mode == "keys":
        keys = {}
        for b in rest:
            for v, r, d in runs(b):
                keys.setdefault(v, {})[f"{b}:{r}"] = AP.final_key(_load(os.path.join(d, "gt_v3_final.json")))
        ok = True
        for v, k in sorted(keys.items()):
            same = len(set(k.values())) == 1
            ok &= same
            print(v, "TRUNG" if same else "LECH", len(k), "lan", sorted({x[:12] for x in k.values()}))
        return 0 if ok and keys else 1
    if mode == "neutral":
        for v, r, d in runs(rest[0]):
            if r != "run1":
                continue
            f = _load(os.path.join(d, "gt_v3_final.json"))
            un = Counter(n["origin"] for n in f["neutral"] if n["tier"] == "neutral_unmapped")
            print(v, f["manifest_sha256"][:12], "counts", f["counts"], "khong the hien duoc", sum(un.values()))
            for a, t in neutral_table(f).items():
                print("  ", a, t)
        return 0
    a = {(x["origin"], x["pattern"]): x for x in map(json.loads, open(os.path.join(rest[0], "audit.jsonl"), encoding="utf-8"))}
    b = {(x["origin"], x["pattern"]): x for x in map(json.loads, open(os.path.join(rest[1], "audit.jsonl"), encoding="utf-8"))}
    print("chi mot ben:", len(set(a) ^ set(b)))
    c = Counter((b[k]["app"], b[k]["tier"], a[k]["tier"]) for k in a if k in b)
    for k, n in sorted(c.items()):
        print("  ", *k, n)
    for k in sorted(a):
        if k in b and a[k]["tier"] != b[k]["tier"]:
            print("   ", k[1], b[k]["tier"], "->", a[k]["tier"], "|", a[k]["reason"], "| oracle", a[k]["oracle_status"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
