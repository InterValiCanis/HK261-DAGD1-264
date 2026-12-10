"""Hieu chuan nhieu may: so N lan chay CUNG bien the (mac dinh t01-s1) tren N may.

    python scripts/compare_runs.py may-nha=exports/p4/t01-s1 azure=<dir> oracle=<dir> [--out exports/p4/diag/calib_t01-s1]

Moi <dir> la thu muc ket qua bien the (exports/p4/<v> hoac results/<may>/variants/<v>). May DAU = tham chieu.
So:
  fact      : tap (type, value) cua attacker_facts.json -> them/thieu so voi tham chieu (PHAI bang 0 de dat);
  chi phi   : C_lib_actual tong + theo action (don vi thuc phia muc tieu) -> lech tuyet doi/tuong doi;
  toc do    : wall_s tong + theo action, max 1 s truot phia mang (rate_net);
  goi rot   : sniffer kernel_drops (run_manifest; None = sniffer cu khong ghi), so moc M nhan duoc.
Dat = fact giong het VA chi phi lech <= COST_TOL VA khong may nao rot goi (>0).
"""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.lib import storage as ST  # noqa: E402

COST_TOL = 0.02          # lech chi phi thuc tuong doi toi da so voi may tham chieu


def _j(d, f):
    p = os.path.join(d, f)
    return json.load(open(p, encoding="utf-8")) if os.path.exists(p) else None


def load(d):
    lib = _j(d, "lib_result.json") or {}
    man = _j(d, "run_manifest.json") or {}
    facts = _j(d, "attacker_facts.json") or lib.get("attacker_facts") or []
    sn = man.get("sniffer") or {}
    return {"facts": {(f["type"], f["value"]) for f in facts},
            "cost": lib.get("C_lib_actual"), "cmax": lib.get("C_lib_cmax"), "wall_s": lib.get("wall_s"),
            "per_action": {a: {"actual": p.get("actual"), "wall_s": p.get("wall_total_s")}
                           for a, p in (lib.get("per_action") or {}).items()},
            "rate_max_1s": (man.get("rate_net") or {}).get("max_1s_sliding"),
            "kernel_drops": sn.get("kernel_drops"), "marks": (sn.get("counts") or {}).get("M"),
            "commit": man.get("commit"), "library_config_sha256": man.get("library_config_sha256")}


def compare(runs):
    """runs: [(nhan, du lieu load())] ; may dau = tham chieu."""
    ref_name, ref = runs[0]
    rows, ok = [], True
    for name, r in runs:
        add, miss = sorted(r["facts"] - ref["facts"]), sorted(ref["facts"] - r["facts"])
        dc = None if r["cost"] is None or ref["cost"] in (None, 0) else (r["cost"] - ref["cost"]) / ref["cost"]
        act = {a: {"cost_delta": (p["actual"] or 0) - ((ref["per_action"].get(a) or {}).get("actual") or 0),
                   "wall_ratio": (round(p["wall_s"] / ref["per_action"][a]["wall_s"], 3)
                                  if p["wall_s"] and (ref["per_action"].get(a) or {}).get("wall_s") else None)}
               for a, p in sorted(r["per_action"].items())}
        row_ok = (not add and not miss and (dc is None or abs(dc) <= COST_TOL) and not (r["kernel_drops"] or 0))
        ok &= row_ok
        rows.append({"machine": name, "ok": row_ok, "facts": len(r["facts"]), "facts_extra": add[:50],
                     "facts_missing": miss[:50], "cost": r["cost"], "cost_rel_delta": None if dc is None else round(dc, 4),
                     "wall_s": r["wall_s"], "speed_vs_ref": (round(ref["wall_s"] / r["wall_s"], 3)
                                                             if r["wall_s"] and ref["wall_s"] else None),
                     "rate_max_1s": r["rate_max_1s"], "kernel_drops": r["kernel_drops"], "marks": r["marks"],
                     "commit": r["commit"], "library_config_sha256": r["library_config_sha256"],
                     "actions_cost_diff": {a: x for a, x in act.items() if x["cost_delta"]},
                     "actions_wall_ratio": {a: x["wall_ratio"] for a, x in act.items()}})
    same_cfg = len({r["library_config_sha256"] for _, r in runs}) == 1
    return {"reference": ref_name, "ok": ok and same_cfg, "same_config": same_cfg, "cost_tol": COST_TOL, "rows": rows}


def render(rep):
    md = [f"# Hieu chuan nhieu may (tham chieu: {rep['reference']})", "",
          f"dat: {rep['ok']} - cung hash cau hinh: {rep['same_config']} - dung sai chi phi {rep['cost_tol']:.0%}", "",
          "| may | dat | fact | them | thieu | chi phi thuc | lech | wall (s) | toc do/ref | max 1 s | goi rot | moc M |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rep["rows"]:
        md.append(f"| {r['machine']} | {r['ok']} | {r['facts']} | {len(r['facts_extra'])} | {len(r['facts_missing'])} | "
                  f"{r['cost']} | {r['cost_rel_delta']} | {r['wall_s']} | {r['speed_vs_ref']} | {r['rate_max_1s']} | "
                  f"{r['kernel_drops']} | {r['marks']} |")
    for r in rep["rows"]:
        if r["facts_extra"] or r["facts_missing"] or r["actions_cost_diff"]:
            md += ["", f"## {r['machine']}", ""]
            md += [f"- them: {t} {v}" for t, v in r["facts_extra"]] + [f"- thieu: {t} {v}" for t, v in r["facts_missing"]]
            md += [f"- chi phi {a}: {x['cost_delta']:+d}" for a, x in r["actions_cost_diff"].items()]
    return "\n".join(md) + "\n"


def main(argv):
    opt = lambda n, d=None: argv[argv.index(n) + 1] if n in argv else d  # noqa: E731
    pairs = [a.split("=", 1) for a in argv[1:] if "=" in a and not a.startswith("--")]
    if len(pairs) < 2:
        raise SystemExit(__doc__)
    rep = compare([(n, load(d)) for n, d in pairs])
    out = opt("--out", os.path.join(ROOT, "exports", "p4", "diag", "calib_t01-s1"))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    ST.write_json_atomic(out + ".json", rep)
    ST.write_text_atomic(out + ".md", render(rep))
    print(render(rep))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
