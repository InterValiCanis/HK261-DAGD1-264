"""So lieu cho tham dinh GVHD 16/12: CHI doc du lieu da co, khong chay luot moi. Bo sung sau pilot, da xem du lieu.

(1) truy vet phan mo rong (TASK 38 B=2500/5000/10000, TASK 41) bang dung ham cua t37_trace, tinh rieng, khong cong vao 846;
(3) dem luot theo loai x phuong phap cho precision/F1 34d + F1 quy uoc 0; (4) 8 cap greedy_static; (5) quy mo GT dev.
python scripts/review_gvhd_1612.py --runs2500 <goc chua <may>/.../run_manifest.json> --home D:/wt_s38_home"""
import argparse
import csv
import glob
import json
import os
import re
import statistics as st
import sys
import tarfile
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import t37_trace as TR  # noqa: E402

PD = os.path.join(ROOT, "exports", "p7")
TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")
KEY = re.compile(r"exports/p7/runs/([^/]+)/([^/]+)/run_manifest\.json$")


def trace(a):
    runs, dup = defaultdict(dict), []

    def put(lv, k, src, man):
        if k in runs[lv]:
            dup.append([lv, k, src, runs[lv][k][0], runs[lv][k][1] == man])
            return
        runs[lv][k] = (src, man)
    import zstandard
    for p in sorted(glob.glob(f"{a.runs2500}/**/run_manifest.json", recursive=True)
                    + glob.glob(f"{a.home}/exports/p7/runs/*/*/run_manifest.json")):
        q = p.replace("\\", "/")
        m = KEY.search(q)
        if m and re.search(r"_B2500_k\d$", m[2]):
            put("32c B=2500", f"{m[1]}/{m[2]}", "may-nha" if q.startswith(a.home) else q[len(a.runs2500) + 1:].split("/")[0],
                json.load(open(p, encoding="utf-8")))
    for f, rx in (("t38_runs_B5000_B10000_5may_20261216", KEY), ("t41_ev6_azure_20261216", re.compile(r"(r\d\d_\d\d)/export/run_manifest\.json$"))):
        with open(f"{TR.ARCH}/{f}.tar.zst", "rb") as fh, tarfile.open(
                fileobj=zstandard.ZstdDecompressor().stream_reader(fh), mode="r|") as tf:
            for m in tf:
                g = rx.search(m.name)
                if not g:
                    continue
                man = json.loads(tf.extractfile(m).read())
                if "t41" in f:
                    put("TASK 41 (EV6 lặp lại)", g[1], "azure", man)
                elif re.search(r"_B(5000|10000)_k\d$", g[2]):
                    put("32c B=" + re.search(r"_B(\d+)_", g[2])[1], f"{g[1]}/{g[2]}", m.name.split("/")[1], man)
    have = TR.archive_hashes()
    old = json.load(open(os.path.join(ROOT, "exports", "kpi", "trace_t37.json"), encoding="utf-8"))
    seen = {k for e in old for k in e["runs"] if "/" in k}
    out = {}
    for lv in sorted(runs, key=lambda x: (x[0] == "T", len(x), x)):
        rows = {}
        for k, (src, man) in sorted(runs[lv].items()):
            ok, n, miss = TR.status(man, have)
            rows[k] = {"src": src, "ok": ok, "n_raw": n, "missing": miss,
                       "where": sorted({have[h] for h in TR.raw_files(man).values() if h in have})}
        out[lv] = {"n": len(rows), "n_ok": sum(r["ok"] for r in rows.values()), "n_raw_files": sum(r["n_raw"] for r in rows.values()),
                   "by_machine": dict(Counter(r["src"] for r in rows.values())),
                   "overlap_with_846": sorted(k for k in rows if k in seen), "runs": rows}
        print(lv, out[lv]["n"], out[lv]["n_ok"], out[lv]["by_machine"], "trung 846:", len(out[lv]["overlap_with_846"]),
              [(k, r["n_raw"], r["missing"][:2]) for k, r in rows.items() if not r["ok"]][:3])
    return {"levels": out, "duplicate_names": dup}


def f1_zero(x):
    """F1 = 2TP/(2TP+FP+FN); GT > 0 nen mau so > 0 -> luot khong du doan = 0."""
    return 2 * x["TP_11"] / (2 * x["TP_11"] + x["FP_11"] + x["GT"] - x["TP_11"])


def prf(S):
    rows = []
    vs = list(S["variants"])
    for p in S["policies"]:
        fill = f"{vs[0]}/{p}_B1000" in S["per_run"]
        for B in (S["B_grid"] if fill else [10000]):
            for t in TYPES:
                xs = [S["per_run"][f"{v}/{p}_B{B}" if fill else f"{v}/{p}"]["per_type"][t] for v in vs]
                pos = [x for x in xs if x["GT"] > 0]
                pr = [x["precision_11"] for x in pos if x["precision_11"] is not None]
                f1 = [x["f1_11"] for x in pos if x["f1_11"] is not None]
                z = [f1_zero(x) for x in pos]
                for x, y in zip(pos, z):
                    assert x["f1_11"] is None or abs(x["f1_11"] - y) < 1e-4
                rows.append({"method": p, "B": B, "type": t, "runs": len(xs), "gt_positive": len(pos),
                             "gt_empty_with_pred": sum(x["GT"] == 0 and x["n_facts"] > 0 for x in xs),
                             "both_empty": sum(x["GT"] == 0 and not x["n_facts"] for x in xs),
                             "no_fact": sum(not x["n_facts"] for x in pos),
                             "only_neutral": sum(x["n_facts"] > 0 and x["TP_11"] + x["FP_11"] == 0 for x in pos),
                             "pred_all_wrong": sum(x["TP_11"] == 0 and x["FP_11"] > 0 for x in pos),
                             "in_precision": len(pr), "in_f1": len(f1),
                             "precision_med": round(st.median(pr), 4) if pr else None,
                             "recall_med": round(st.median(x["recall"] for x in pos), 4) if pos else None,
                             "f1_med": round(st.median(f1), 4) if f1 else None,
                             "f1_zero_med": round(st.median(z), 4) if z else None})
    return rows


def paired(S):
    rows = []
    for v in S["variants"]:
        r = {"variant": v}
        for B in (1000, 10000):
            x = S["per_run"][f"{v}/greedy_static_B{B}"]["per_type"]["endpoint"]
            r.update({f"endpoint_dung_B{B}": x["TP_11"], f"endpoint_sai_B{B}": x["FP_11"], f"precision_endpoint_B{B}": x["precision_11"],
                      f"_p{B}": x["TP_11"] / (x["TP_11"] + x["FP_11"])})
        r["hieu_dung"] = r["endpoint_dung_B10000"] - r["endpoint_dung_B1000"]
        r["hieu_sai"] = r["endpoint_sai_B10000"] - r["endpoint_sai_B1000"]
        r["hieu_precision"] = round(r.pop("_p10000") - r.pop("_p1000"), 4)
        rows.append(r)
    return rows


def gt_size():
    per, uniq, neu = {}, defaultdict(set), {}
    for d in sorted(glob.glob(os.path.join(ROOT, "exports", "gt_v3", "may-nha", "t0[1-4]-s[12]"))):
        v = os.path.basename(d)
        g = json.load(open(os.path.join(d, "run1", "gt_v3_final.json"), encoding="utf-8"))
        c = Counter(f["type"] for f in g["facts"])
        per[v] = {t: c[t] for t in TYPES}
        neu[v] = dict(Counter(n["tier"] for n in g["neutral"]))
        ep = {f["value"]: (f["attributes"]["app"], f["attributes"]["route"]) for f in g["facts"] if f["type"] == "endpoint"}
        for f in g["facts"]:
            if f["type"] == "endpoint":
                uniq["endpoint"].add(ep[f["value"]])
            elif f["type"] == "exposure":
                uniq["exposure"].add((f["attributes"]["rule"],) + ep.get(f["attributes"].get("endpoint"), (f["value"],)))
            elif f["type"] == "technology":
                uniq["technology"].add(f["value"])
    assert len(per) == 8
    return {"per_variant": per, "total": {t: sum(x[t] for x in per.values()) for t in TYPES}, "neutral_excluded_endpoint_rows": neu,
            "distinct_across_variants": {t: len(s) for t, s in uniq.items()},
            "endpoint_by_app": dict(Counter(a for a, _ in uniq["endpoint"]))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs2500", required=True)
    ap.add_argument("--home", required=True)
    a = ap.parse_args()
    a.runs2500, a.home = a.runs2500.replace("\\", "/").rstrip("/"), a.home.replace("\\", "/").rstrip("/")
    S = json.load(open(os.path.join(PD, "pilot_summary.json"), encoding="utf-8"))
    res = {"label": "bổ sung sau pilot, đã xem dữ liệu; chỉ đọc dữ liệu đã có", "trace_extension": trace(a), "prf_counts": prf(S),
           "paired_greedy_static": paired(S), "gt_dev": gt_size()}
    # kiem nguoc voi pilot_summary.aggregate (nguon Bang 27)
    for r in res["prf_counts"]:
        ag = S["aggregate"][r["method"]][str(r["B"])]
        for k, f in (("precision_med", "precision_11"), ("f1_med", "f1_11")):
            x = ag.get(f"{f}_{r['type']}")
            if x and x.get("n"):
                assert abs(x["median"] - r[k]) < 2e-4, (r, x)
    # GT trong bo cham = GT dem tu tep
    for v, c in res["gt_dev"]["per_variant"].items():
        assert c == {t: S["per_run"][f"{v}/greedy_static_B1000"]["per_type"][t]["GT"] for t in TYPES}, v
    p = os.path.join(PD, "review_gvhd_1612.json")
    with open(p + ".tmp", "w", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, ensure_ascii=False, indent=1)
    os.replace(p + ".tmp", p)
    for name, rows in (("review_prf_counts", res["prf_counts"]), ("review_paired_greedy_static", res["paired_greedy_static"])):
        with open(os.path.join(PD, name + ".csv"), "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, list(rows[0]), lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
    print("trung ten:", len(res["trace_extension"]["duplicate_names"]))
    print(json.dumps(res["gt_dev"], ensure_ascii=False))
    P = res["paired_greedy_static"]
    for c in list(P[0])[1:]:
        x = [r[c] for r in P]
        print(c, x, "med", st.median(x), "+", sum(y > 0 for y in x), "-", sum(y < 0 for y in x))
    for r in res["prf_counts"]:
        if r["in_f1"] != 8 or r["no_fact"] or r["only_neutral"]:
            print({k: r[k] for k in r if k not in ("runs",)})


if __name__ == "__main__":
    main()
