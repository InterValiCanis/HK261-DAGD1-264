"""Nang luc bo sinh (P11, offline, KHONG dung lab, KHONG doi danh sach seed; chi t01-t04, khong cham held-out).

    python scripts/p4_gen_capacity.py [--seeds 30] [--draws 40]

(a) resolve(t, s), s = 1..N: moi seed lay lan rut dau tien dat EV7 va co vector vi tri KHAC moi seed nho hon
    (<= MAX_DRAWS lan rut). Dem so vector duy nhat, seed dau tien that bai (het bien the moi), Jaccard giua cac cap.
(b) Lay mau tho: _resolve_once(t, s, draw) voi s = 1..N, draw = 0..D-1 -> so vector vi tri KHAC nhau dat EV7 trong
    mau (can duoi cua kich thuoc khong gian; vector = tap (vai tro, app, cong, scheme, sau_proxy)).
Jaccard tinh tren tap tuple (app, cong, scheme, sau_proxy) nhu p4_report (do tuong tu; khoang cach = 1 - J).
Ket qua: exports/p4/diag/generator_capacity.{json,md}.
"""
import itertools
import json
import os
import statistics
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from v2 import generate as gen  # noqa: E402

TOPOLOGIES = ("t01", "t02", "t03", "t04")


def jacc(a, b):
    return len(a & b) / len(a | b) if a | b else 1.0


def capacity(t, n_seeds, n_draws):
    t0 = time.monotonic()
    vecs, fail = {}, None
    for s in range(1, n_seeds + 1):
        try:
            vecs[s] = gen.resolve(t, s)
        except ValueError as e:
            fail = {"seed": s, "error": str(e)}
            break
    pv = {s: gen.position_vector(m) for s, m in vecs.items()}
    jt = {s: gen.jaccard_tuples(m) for s, m in vecs.items()}
    pairs = [(a, b, jacc(jt[a], jt[b])) for a, b in itertools.combinations(sorted(jt), 2)]
    lo = min(pairs, key=lambda x: x[2]) if pairs else None
    hi = max(pairs, key=lambda x: x[2]) if pairs else None
    tpl = gen.load_yaml(os.path.join(gen.TEMPLATES, t + ".yaml"))
    raw, valid, tried = set(), 0, 0
    for s in range(1, n_seeds + 1):
        for d in range(n_draws):
            tried += 1
            try:
                m = gen._resolve_once(tpl, s, d)
            except gen._Redraw:
                continue
            if gen.ev7(m):
                valid += 1
                raw.add(gen.position_vector(m))
    first5 = [jacc(jt[a], jt[b]) for a, b in itertools.combinations(range(1, 6), 2) if a in jt and b in jt]
    return {"topology": t, "seeds_resolved": len(vecs), "unique_vectors": len(set(pv.values())),
            "first_failure": fail,
            "jaccard_min": round(lo[2], 4) if lo else None, "jaccard_min_pair": lo[:2] if lo else None,
            "jaccard_max": round(hi[2], 4) if hi else None, "jaccard_max_pair": hi[:2] if hi else None,
            "jaccard_mean": round(statistics.mean(p[2] for p in pairs), 4) if pairs else None,
            "jaccard_min_seeds_1_5": round(min(first5), 4) if first5 else None,
            "identical_tuple_sets": sum(1 for p in pairs if p[2] == 1.0),
            "raw_sample": {"draws_tried": tried, "ev7_valid": valid, "distinct_vectors": len(raw)},
            "seconds": round(time.monotonic() - t0, 1)}


def render(rs, n_seeds, n_draws):
    md = ["# Nang luc bo sinh (t01-t04, offline)", "",
          f"resolve seed 1..{n_seeds} (moi seed: lan rut dau tien dat EV7 va vector vi tri khac moi seed nho hon, "
          f"<= {gen.MAX_DRAWS} lan rut); mau tho {n_seeds} seed x {n_draws} lan rut. Jaccard = do TUONG TU tren tap "
          "tuple (app, cong, scheme, sau_proxy); 1 = trung tap tuple (vector van khac nhau o vai tro).", "",
          "| topology | seed resolve duoc | vector khac nhau | seed that bai dau tien | Jaccard min (cap) | Jaccard max "
          "(cap) | Jaccard TB | cap trung tap tuple | min J seed 1-5 | mau tho: hop le / vector khac nhau |",
          "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rs:
        f = r["first_failure"]["seed"] if r["first_failure"] else "-"
        md.append(f"| {r['topology']} | {r['seeds_resolved']} | {r['unique_vectors']} | {f} | {r['jaccard_min']} "
                  f"{tuple(r['jaccard_min_pair'] or ())} | {r['jaccard_max']} {tuple(r['jaccard_max_pair'] or ())} | "
                  f"{r['jaccard_mean']} | {r['identical_tuple_sets']} | {r['jaccard_min_seeds_1_5']} | "
                  f"{r['raw_sample']['ev7_valid']}/{r['raw_sample']['draws_tried']} / "
                  f"{r['raw_sample']['distinct_vectors']} |")
    md += ["", "So 'vector khac nhau' cua mau tho la CAN DUOI kich thuoc khong gian (chua bao hoa duoc chung minh); "
           "cot 'vector khac nhau' cua resolve = so seed da cho vector moi (khong seed nao trong 1..N that bai).",
           "", "Chi bao cao: danh sach seed dung trong thi nghiem KHONG doi."]
    return "\n".join(md) + "\n"


if __name__ == "__main__":
    a = sys.argv
    n = int(a[a.index("--seeds") + 1]) if "--seeds" in a else 30
    d = int(a[a.index("--draws") + 1]) if "--draws" in a else 40
    rs = []
    for t in TOPOLOGIES:
        r = capacity(t, n, d)
        print(json.dumps(r), flush=True)
        rs.append(r)
    base = os.path.join(ROOT, "exports", "p4", "diag", "generator_capacity")
    with open(base + ".json", "w", encoding="utf-8") as fh:
        json.dump({"seeds": n, "draws": d, "max_draws": gen.MAX_DRAWS, "results": rs}, fh, indent=1)
    with open(base + ".md", "w", encoding="utf-8") as fh:
        fh.write(render(rs, n, d))
