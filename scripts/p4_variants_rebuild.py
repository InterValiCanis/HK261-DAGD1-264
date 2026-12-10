"""Dung lai exports/p4/variants.json TU BO SINH (seed -> gen.resolve -> manifest) + so do da luu (exports/p4/*),
doi chieu hash voi build/<t>-s<n>/resolved_manifest.sha256 va voi variants.json hien co. Khong va tay.

    python scripts/p4_variants_rebuild.py            # ghi exports/p4/variants.json + exports/p4/diag/variants_rebuild.json
    python scripts/p4_variants_rebuild.py --check    # chi doi chieu, khong ghi variants.json
"""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from v2 import generate as gen  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")
TIDS = ("t01", "t02", "t03", "t04")
SEEDS = range(1, 6)
# truong do dac lay tu ban ghi cu (khong suy ra duoc tu bo sinh) - CHI so do, khong lay thong tin bien the
MEASURED = ("status", "startup_s", "health_first_s", "ram_mib_total", "ram_mib", "no_default_route", "clean",
            "restarts", "oracle", "free_c_gb_before", "free_c_gb_after", "storage", "error")


def variant_row(m):
    import p4_run
    return p4_run.variant_row(m)


def rebuild(check_only=False):
    vp = os.path.join(EXP, "variants.json")
    old = {(v["template"], v["seed"]): v for v in json.load(open(vp, encoding="utf-8"))} if os.path.exists(vp) else {}
    rows, diffs = [], []
    for t in TIDS:
        for s in SEEDS:
            m = gen.resolve(t, s)
            h = gen.manifest_hash(m)
            bd = os.path.join(ROOT, "build", f"{t}-s{s}")
            ed = os.path.join(EXP, f"{t}-s{s}")
            built = open(os.path.join(bd, "resolved_manifest.sha256")).read().split()[0] \
                if os.path.exists(os.path.join(bd, "resolved_manifest.sha256")) else None
            prev = old.get((t, s), {})
            d = {"variant": f"{t}-s{s}", "generator_sha256": h, "build_sha256": built,
                 "variants_json_sha256": prev.get("manifest_sha256"),
                 "build_match": built == h, "variants_json_match": prev.get("manifest_sha256") in (None, h)}
            vr = variant_row(m)
            if prev.get("variant") and json.loads(json.dumps(prev["variant"], default=list)) != \
                    json.loads(json.dumps(vr, default=list)):
                d["variant_row_diff"] = sorted(k for k in vr if json.dumps(vr[k], default=list) !=
                                               json.dumps(prev["variant"].get(k), default=list))
            diffs.append(d)
            r = {"template": t, "seed": s, "manifest_sha256": h, "generator": m["generator"], "variant": vr}
            for k in MEASURED:
                if k in prev:
                    r[k] = prev[k]
            gp = os.path.join(ed, "gt.json")
            if os.path.exists(gp):
                gt = json.load(open(gp, encoding="utf-8"))
                rel = json.load(open(os.path.join(ed, "gt_relaxed.json"), encoding="utf-8"))
                if gt.get("manifest_sha256") not in (None, h):
                    d["gt_manifest_mismatch"] = gt.get("manifest_sha256")
                r.update({"gt_counts": gt["counts"], "gt_relaxed_counts": rel["counts"],
                          "relaxed_added": rel["relaxed_added"], "waf_protected": gt["waf_protected"]["counts"]})
                r.setdefault("oracle", gt.get("oracle"))
            cp = os.path.join(ed, "coverage_oracle.json")
            if os.path.exists(cp):
                cov = json.load(open(cp, encoding="utf-8"))
                r["coverage_oracle"] = {k: cov[k] for k in ("covered", "total", "ratio")}
                r["coverage_missed"] = cov["missed"]
                if "recheck" in cov:
                    r["coverage_recheck"] = cov["recheck"]
            lp = os.path.join(ed, "lib_result.json")
            if os.path.exists(lp):
                r["library"] = json.load(open(lp, encoding="utf-8"))
            missing = [k for k in ("health_first_s", "ram_mib") if k not in r]
            if missing:
                r["missing_measurements"] = missing      # do lai o lan boot ke tiep cua bien the
            rows.append(r)
    out = {"n": len(rows), "build_mismatch": [d["variant"] for d in diffs if not d["build_match"]],
           "variants_json_mismatch": [d["variant"] for d in diffs if not d["variants_json_match"]],
           "variant_row_diff": {d["variant"]: d["variant_row_diff"] for d in diffs if d.get("variant_row_diff")},
           "gt_manifest_mismatch": {d["variant"]: d["gt_manifest_mismatch"] for d in diffs
                                    if d.get("gt_manifest_mismatch")},
           "missing_measurements": {f"{r['template']}-s{r['seed']}": r["missing_measurements"] for r in rows
                                    if r.get("missing_measurements")},
           "detail": diffs}
    os.makedirs(os.path.join(EXP, "diag"), exist_ok=True)
    ST.write_json_atomic(os.path.join(EXP, "diag", "variants_rebuild.json"), out)
    if not check_only:
        ST.write_json_atomic(vp, rows)
    return out


if __name__ == "__main__":
    o = rebuild("--check" in sys.argv)
    print(json.dumps({k: v for k, v in o.items() if k != "detail"}, indent=1))
