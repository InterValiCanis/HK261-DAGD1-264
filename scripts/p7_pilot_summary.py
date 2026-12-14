"""TASK 30a: chấm pilot P7 theo GT v3 (offline, KHÔNG chạy lab, KHÔNG đổi bộ chấm/baseline/ngưỡng).

    python scripts/p7_pilot_summary.py --src D:/wt_pkg_home --src D:/wt_pkg_azure \
        --sensor-root D:/wt_round2_prep --sensor-root D:/pilot_azure_full
        -> exports/p7/pilot_summary.{md,json} + exports/p7/figs/{recall_budget,pareto_<sensor>}.pdf

--src          : gốc chứa exports/p7/runs/<v>/<chính sách>/ (nhánh results/*-pilot-*) + build/<b>/logs/proxy
--sensor-root  : gốc chứa build/<b>/{suricata,zeek}/logs/*.zst của chính run đó (máy chạy)
Mẫu số độ phủ thư viện: exports/p7/ustar.json (U*(∞) = hợp mọi lần gọi vòng 2; t03: log gốc và log AIMD).

Định nghĩa (ghi lại trong md):
- recall: score.recall(GT v3 chấm được, fact attacker) như 21d/30b; macro theo K_eff, U1 = U_alpha=1.
- precision/F1 theo loại: CHỈ khi phép khớp của loại đó là song ánh trên các cặp khớp (mỗi mục GT khớp đúng 1 fact và
  mỗi fact khớp đúng 1 mục GT) -> TP, FP, FN cùng đơn vị. Ngược lại NA + lý do (nhiều-một), không ghép P phía dự đoán với R
  phía GT.
- chính sách tiền tố (best_fixed_dev, fixed_all, passive_only, workflow_reproduced: 1 run, B = 10000): giá trị tại B =
  phủ của tiền tố các lần gọi có spent_after <= B (cắt từ log, không chạy lại).
- chi phí: request = spent (đơn vị Gateway); byte gửi/nhận = Zeek conn.log orig_bytes/resp_bytes của IP attacker.
- trùng lặp: dòng access log proxy của attacker có (method, host, path) đã gặp; chỉ HTTP qua proxy.
- request không sinh fact mới: tổng actual của lần gọi ok có new_facts rỗng / tổng actual (đơn vị lần gọi).
- thời gian: cộng dồn issue+measure+decide+apply+env_retry theo lần gọi (không gồm dựng lab).
"""
import argparse
import glob
import io
import json
import os
import random
import statistics
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from reconf.lib import score as SC, runner as RN  # noqa: E402
from v2 import generate as gen  # noqa: E402
import gt_v3_21d as D21  # noqa: E402

VARIANTS = ["t01-s1", "t01-s2", "t02-s1", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2"]
B_GRID = [1000, 2500, 5000, 10000]
FILL = ["oracle_fixed", "best_fixed_dev_fill", "greedy_static", "dp_privileged", "eps_greedy", "ucb",
        "linucb_cost_only", "random_fill"]
PREFIX = ["best_fixed_dev", "fixed_all", "workflow_reproduced", "passive_only"]
POLICIES = FILL + PREFIX
SENSORS = ["suricata", "zeek", "crs"]
TYPES = SC.TYPES
OUT = os.path.join(ROOT, "exports", "p7")
EXPECTED_DIRS = len(FILL) * len(B_GRID) + len(PREFIX)          # 36 / biến thể


def _j(p):
    return json.load(open(p, encoding="utf-8"))


def _rows(p):
    return [json.loads(x) for x in open(p, encoding="utf-8") if x.strip()]


def _zlines(p):
    import zstandard
    if not p or not os.path.exists(p):
        return None
    return io.TextIOWrapper(zstandard.ZstdDecompressor().stream_reader(open(p, "rb")), encoding="utf-8",
                            errors="replace")


def _zeek(p):
    rd = _zlines(p)
    if rd is None:
        return None
    fields, out = None, []
    for ln in rd:
        ln = ln.rstrip("\n")
        if ln.startswith("#fields"):
            fields = ln.split("\t")[1:]
        elif ln and not ln.startswith("#") and fields:
            out.append(dict(zip(fields, ln.split("\t"))))
    return out


def _find(roots, rel):
    for r in roots:
        p = os.path.join(r, rel)
        if os.path.exists(p):
            return p
    return None


def _unslot(slot):
    if not slot:
        return lambda x: x
    from reconf.lib.slot import Slot
    return Slot(slot).unmap_ip


# ---------------------------------------------------------------- một run
def score_run(d, v, gtc, srcs, sroots):
    run, man = _j(os.path.join(d, "run.json")), _j(os.path.join(d, "run_manifest.json"))
    L = run.get("library") or {}
    slot = int(man.get("slot") or run.get("slot") or 0)
    RN.configure(slot)
    att_ip = RN.ATTACKER_IP
    um = _unslot(slot)
    g3, neu = gtc[v]
    facts = _j(os.path.join(d, "attacker_facts.json"))
    fd = {(f["type"], um(f["value"])): {"attrs": f.get("attrs") or {}} for f in facts}
    r, hits, by_type = SC.recall(g3, fd, neutral=neu)
    totals = {t: len(by_type[t]) for t in TYPES}
    eff = [t for t in TYPES if totals[t]]
    w = {(t, g): 1.0 / (len(eff) * totals[t]) for t in eff for g in by_type[t]}
    cover = defaultdict(set)
    for t in TYPES:
        for g, vs in hits[t].items():
            for val in vs:
                cover[(t, val)].add((t, g))
    per_type = {}
    for t in TYPES:
        p = r["per_type"][t]
        cnt = Counter(a for vs in hits[t].values() for a in vs)
        bij = all(len(vs) <= 1 for vs in hits[t].values()) and all(c == 1 for c in cnt.values())
        x = {"GT": p["total"], "found": p["found"], "n_facts": p.get("n_facts"), "fp": p.get("fp"),
             "neutral": p.get("neutral", 0), "recall": p["recall"], "matched_facts": len(cnt)}
        if not p["total"]:
            x.update(precision=None, f1=None, pf_na="GT rỗng (loại không vào K_eff)")
        elif not bij:
            x.update(precision=None, f1=None, pf_na=f"khớp nhiều-một: {p['found']} mục GT <-> {len(cnt)} fact")
        else:
            tp, fp, fn = p["found"], p.get("fp") or 0, p["total"] - p["found"]
            pr = tp / (tp + fp) if tp + fp else None
            rc = tp / (tp + fn)
            x.update(TP=tp, FP=fp, FN=fn, precision=None if pr is None else round(pr, 4),
                     f1=None if pr is None or pr + rc == 0 else round(2 * pr * rc / (pr + rc), 4),
                     pf_na=None if pr is not None else "không có fact dự đoán")
        per_type[t] = x
    # tiến trình theo lần gọi
    log = _rows(os.path.join(d, "policy_log.jsonl"))
    got, curve, tsum = set(), [], 0.0
    act_tot = act_nonew = 0
    ttff = ttfgt = None
    dec, env_fault, env_retry, tdown = Counter(), 0, 0, 0
    for row in log:
        dec[row.get("decision")] += 1
        if row.get("decision") != "ok":
            continue
        tm = row.get("timing") or {}
        tsum += sum(float(tm.get(k) or 0) for k in ("issue_s", "measure_s", "decide_s", "apply_s", "env_retry_s"))
        a = int(row.get("actual") or 0)
        act_tot += a
        nf = row.get("new_facts") or []
        if not nf:
            act_nonew += a
        env_fault += bool(row.get("env_fault"))
        env_retry += int(row.get("env_retry_cost") or 0)
        tdown += bool(row.get("target_down"))
        for t, val in row.get("observed_facts") or []:
            got |= cover.get((t, um(val)), set())
        sp = int(row.get("spent_after") or 0)
        mac = sum(w[i] for i in got if i in w)
        curve.append((sp, round(tsum, 2), round(mac, 6)))
        if nf and ttff is None:
            ttff = {"s": round(tsum, 2), "spent": sp, "action": row.get("action")}
        if mac > 0 and ttfgt is None:
            ttfgt = {"s": round(tsum, 2), "spent": sp, "action": row.get("action")}
    curve_final = curve[-1][2] if curve else 0.0
    # proxy: trùng lặp + mã phản hồi
    bdir = run.get("build_dir") or ""
    prox = _find(srcs, os.path.join(bdir, "logs", "proxy", "access.log.zst"))
    px = None
    if prox:
        n, seen, dup, st = 0, set(), 0, Counter()
        for ln in _zlines(prox):
            if RN._client_of(ln) != att_ip:
                continue
            q = json.loads(ln)
            rq = q.get("request") or {}
            key = (q.get("RequestMethod") or rq.get("method") or q.get("method"),
                   q.get("RequestHost") or rq.get("host") or q.get("host"),
                   q.get("RequestPath") or rq.get("uri") or q.get("uri"))
            n += 1
            dup += key in seen
            seen.add(key)
            s = q.get("DownstreamStatus") or q.get("status")
            s = int(s) if str(s).isdigit() else None
            st["403" if s == 403 else "429" if s == 429 else "4xx_khac" if s and 400 <= s < 500 else
               "5xx" if s and s >= 500 else "2xx_3xx" if s else "khong_ro"] += 1
        px = {"n": n, "dup": dup, "dup_ratio": round(dup / n, 4) if n else None, "status": dict(st)}
    # cảm biến
    sens = {"suricata": None, "zeek": None, "crs": None}
    eve = _zlines(_find(sroots, os.path.join(bdir, "suricata", "logs", "eve.json.zst")))
    if eve is not None:
        c = Counter()
        for ln in eve:
            try:
                q = json.loads(ln)
            except ValueError:
                continue
            if q.get("event_type") == "alert" and RN.alert_role(q) == "attacker":
                al = q.get("alert") or {}
                c[f"{al.get('signature_id')}|{al.get('severity')}|{al.get('signature')}"] += 1
        sens["suricata"] = {"total": sum(c.values()), "by_rule": dict(c),
                            "check_run_json": run.get("sensor_alerts_policy")}
    zd = os.path.join(bdir, "zeek", "logs")
    zc = _zeek(_find(sroots, os.path.join(zd, "conn.log.zst")))
    if zc is not None:
        nt = _zeek(_find(sroots, os.path.join(zd, "notice.log.zst"))) or []
        c = Counter(f"{x.get('note')}|NA" for x in nt if att_ip in (x.get("src"), x.get("id.orig_h")))
        wd = _zeek(_find(sroots, os.path.join(zd, "weird.log.zst"))) or []
        sens["zeek"] = {"total": sum(c.values()), "by_rule": dict(c),
                        "weird_info": dict(Counter(x.get("name") for x in wd if x.get("id.orig_h") == att_ip))}
    by = None
    if zc is not None:
        def _n(x):
            return int(x) if x and x.isdigit() else 0
        mine = [x for x in zc if x.get("id.orig_h") == att_ip]
        by = {"sent": sum(_n(x.get("orig_bytes")) for x in mine), "recv": sum(_n(x.get("resp_bytes")) for x in mine),
              "conns": len(mine)}
    ro = L.get("rate_observed") or {}
    valid_parts = {"status_ok": run.get("status") == "ok", "no_restart": not run.get("restarts"),
                   "no_oom": not run.get("oom_killed"), "budget_ok": bool(L.get("budget_ok")),
                   "rate_ok": not ro.get("violations"), "clean": bool(run.get("clean")),
                   "no_default_route": bool(run.get("no_default_route")) and bool(L.get("attacker_no_default_route"))}
    return {"dir": d.replace(os.sep, "/"), "slot": slot, "policy": L.get("policy"), "B": L.get("B"),
            "behavior": L.get("behavior"), "valid": all(valid_parts.values()), "valid_parts": valid_parts,
            "macro": r["macro"], "micro": r.get("micro"), "U1": (r.get("U") or {}).get("1"), "K_eff": r.get("K_eff"),
            "per_type": per_type, "curve_check": abs(curve_final - r["macro"]) < 1e-3, "curve": curve,
            "spent": L.get("spent"), "n_invocations": L.get("n_invocations"), "wall_s": L.get("wall_s"),
            "active_s": round(tsum, 2), "bytes": by, "proxy": px,
            "nonew_ratio": round(act_nonew / act_tot, 4) if act_tot else None,
            "ttff": ttff, "ttf_gt": ttfgt, "decisions": dict(dec), "env_fault": env_fault,
            "env_retry_cost": env_retry, "target_down": tdown, "stop": L.get("stop"), "sensors": sens,
            "ram_mib_target_startup": run.get("ram_mib_total"), "cpu": None}


def at_budget(x, B):
    """Giá trị tại B của run tiền tố: cắt theo spent_after <= B."""
    mac, sp, s = 0.0, 0, 0.0
    for spent, t, m in x["curve"]:
        if spent > B:
            break
        mac, sp, s = m, spent, t
    return round(mac, 4), sp, s


def reach(x, target):
    if target is None:
        return None
    for spent, t, m in x["curve"]:
        if m >= target - 1e-9:
            return {"spent": spent, "s": t}
    return None


# ---------------------------------------------------------------- thống kê
def stats(vals, rng_seed=0, n_boot=10000):
    v = [x for x in vals if x is not None]
    if not v:
        return {"n": 0}
    v.sort()
    q = statistics.quantiles(v, n=4, method="inclusive") if len(v) > 1 else [v[0]] * 3
    rnd = random.Random(rng_seed)
    bm = sorted(statistics.fmean(rnd.choices(v, k=len(v))) for _ in range(n_boot))
    return {"n": len(v), "median": round(statistics.median(v), 4), "q1": round(q[0], 4), "q3": round(q[2], 4),
            "mean": round(statistics.fmean(v), 4), "ci95_mean": [round(bm[int(0.025 * n_boot)], 4),
                                                                   round(bm[int(0.975 * n_boot) - 1], 4)]}


def libcov(ustar_path):
    u = _j(ustar_path)
    out = {}
    for v, rows in u["variants"].items():
        out[v] = {"round2": rows[0]["U_inf"], "denom": rows[-1]["U_inf"],
                  "aimd": rows[-1]["U_inf"] if len(rows) > 1 else None}
    return out


def cell(x, B):
    """Giá trị của run x tại B (fill: chính run; tiền tố: cắt)."""
    if x["behavior"] == "fill":
        return x["macro"], x["spent"], x["active_s"]
    return at_budget(x, B)


# ---------------------------------------------------------------- tổng hợp
def collect(a):
    gtc, runs, missing = {}, defaultdict(dict), []
    for v in VARIANTS:
        tid, seed = v.split("-s")
        m = gen.resolve(tid, int(seed))
        gt3, _ = D21.load_v3(a.v3, v)
        assert gen.manifest_hash(m) == gt3["manifest_sha256"], v
        gtc[v] = D21.scorer_gt(gt3, m)
    for root in a.src:
        for f in sorted(glob.glob(os.path.join(root, "exports", "p7", "runs", "*", "*", "run.json"))):
            d = os.path.dirname(f)
            v, name = os.path.basename(os.path.dirname(d)), os.path.basename(d)
            if v not in VARIANTS or not os.path.exists(os.path.join(d, "policy_log.jsonl")):
                continue
            runs[v][name] = score_run(d, v, gtc, a.src, a.sensor_root)
            print(v, name, runs[v][name]["macro"], flush=True)
    for v in VARIANTS:
        for p in FILL:
            for B in B_GRID:
                if f"{p}_B{B}" not in runs[v]:
                    missing.append(f"{v}/{p}_B{B}")
        for p in PREFIX:
            if p not in runs[v]:
                missing.append(f"{v}/{p}")
    return runs, missing


def build(runs, missing, lc):
    res = {"B_grid": B_GRID, "policies": POLICIES, "missing": missing, "variants": {}, "per_run": {},
           "aggregate": {}, "delta_sel": {}, "pareto": {}, "invalid": []}
    for v in VARIANTS:
        den = lc[v]["denom"]
        res["variants"][v] = {"lib_coverage": lc[v]}
        for p in POLICIES:
            res["variants"][v][p] = {}
            for B in B_GRID:
                x = runs[v].get(f"{p}_B{B}" if p in FILL else p)
                if not x:
                    continue
                mac, sp, s = cell(x, B)
                c = {"macro": mac, "spent": sp, "active_s": s, "valid": x["valid"],
                     "rel_recall": round(mac / den, 4) if den else None,
                     "rel_recall_round2": round(mac / lc[v]["round2"], 4) if lc[v]["round2"] else None}
                if p in FILL:
                    c.update(U1=x["U1"], per_type={t: {k: x["per_type"][t].get(k) for k in
                                                       ("recall", "precision", "f1", "pf_na")} for t in TYPES},
                             alerts={s_: (x["sensors"][s_] or {}).get("total") for s_ in SENSORS},
                             bytes=x["bytes"], dup_ratio=(x["proxy"] or {}).get("dup_ratio"),
                             nonew_ratio=x["nonew_ratio"], ttff=x["ttff"], status=(x["proxy"] or {}).get("status"),
                             t50=reach(x, 0.5 * den if den else None), t95=reach(x, 0.95 * den if den else None))
                else:
                    c["truncated_from_B"] = x["B"]
                res["variants"][v][p][str(B)] = c
        for name, x in runs[v].items():
            res["per_run"][f"{v}/{name}"] = {k: x[k] for k in x if k != "curve"}
            if not x["valid"]:
                res["invalid"].append({"run": f"{v}/{name}", "parts": x["valid_parts"]})
            if not x["curve_check"]:
                res.setdefault("curve_mismatch", []).append(f"{v}/{name}")
    for p in POLICIES:
        res["aggregate"][p] = {}
        for B in B_GRID:
            cs = [res["variants"][v][p].get(str(B)) for v in VARIANTS]
            cs = [c for c in cs if c]
            ag = {"macro": stats([c["macro"] for c in cs]), "rel_recall": stats([c["rel_recall"] for c in cs]),
                  "spent": stats([c["spent"] for c in cs])}
            if p in FILL:
                ag["U1"] = stats([c["U1"] for c in cs])
                for s_ in SENSORS:
                    ag[f"alerts_{s_}"] = stats([c["alerts"][s_] for c in cs])
                for t in TYPES:
                    ag[f"recall_{t}"] = stats([c["per_type"][t]["recall"] for c in cs])
                ag["dup_ratio"] = stats([c["dup_ratio"] for c in cs])
                ag["nonew_ratio"] = stats([c["nonew_ratio"] for c in cs])
                ag["bytes_sent"] = stats([(c["bytes"] or {}).get("sent") for c in cs])
                ag["bytes_recv"] = stats([(c["bytes"] or {}).get("recv") for c in cs])
            res["aggregate"][p][str(B)] = ag
    for ref in ("best_fixed_dev", "best_fixed_dev_fill"):
        res["delta_sel"][ref] = {}
        for B in B_GRID:
            per = {}
            for v in VARIANTS:
                a_ = res["variants"][v]["oracle_fixed"].get(str(B))
                b_ = res["variants"][v][ref].get(str(B))
                if a_ and b_:
                    per[v] = round(a_["macro"] - b_["macro"], 4)
            res["delta_sel"][ref][str(B)] = {"per_variant": per, "stats": stats(list(per.values()))}
    for s_ in SENSORS:
        res["pareto"][s_] = {}
        for B in B_GRID:
            pts = []
            for p in FILL:
                for v in VARIANTS:
                    c = res["variants"][v][p].get(str(B))
                    if c and c["alerts"][s_] is not None:
                        pts.append({"policy": p, "variant": v, "recall": c["macro"], "alerts": c["alerts"][s_]})
            res["pareto"][s_][str(B)] = pts
    return res


# ---------------------------------------------------------------- hình
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]


def figures(res, outdir):
    import matplotlib
    matplotlib.use("Agg")
    matplotlib.rcParams.update({"pdf.fonttype": 42, "ps.fonttype": 42, "font.family": "DejaVu Sans",
                                "font.size": 8, "axes.spines.top": False, "axes.spines.right": False,
                                "axes.edgecolor": "#9c9c9c", "axes.labelcolor": "#333333",
                                "xtick.color": "#555555", "ytick.color": "#555555"})
    import matplotlib.pyplot as plt
    os.makedirs(outdir, exist_ok=True)
    col = dict(zip(FILL, SERIES))
    fig, ax = plt.subplots(figsize=(6.3, 3.8))
    for p in FILL + PREFIX:
        ys = [res["aggregate"][p][str(B)]["macro"].get("median") for B in B_GRID]
        if p in FILL:
            ax.plot(B_GRID, ys, color=col[p], lw=2, marker="o", ms=4, label=p)
        else:
            k = PREFIX.index(p)
            ax.plot(B_GRID, ys, color=["#555555", "#7a7a7a", "#9c9c9c", "#b8b8b8"][k], lw=1.2,
                    ls=["--", "-.", ":", (0, (6, 2))][k], marker="sD^v"[k], ms=3.5, label=f"{p} (tiền tố)")
    ax.set_xscale("log")
    ax.set_xticks(B_GRID)
    ax.set_xticklabels([str(B) for B in B_GRID])
    ax.set_xlabel("Ngân sách B (đơn vị Gateway)")
    ax.set_ylabel("Recall macro GT v3 (trung vị 8 biến thể)")
    ax.set_ylim(0, 1)
    ax.grid(axis="y", color="#e6e6e6", lw=0.6)
    ax.legend(fontsize=6.5, frameon=False, loc="center left", bbox_to_anchor=(1.01, 0.5))
    ax.annotate("oracle_fixed, best_fixed_dev(_fill), dp_privileged\ntrùng nhau (chỉ DNS/IP + ít dịch vụ)",
                xy=(3000, 0.362), xytext=(1900, 0.24), fontsize=6.5, color="#333333",
                arrowprops={"arrowstyle": "-", "color": "#9c9c9c", "lw": 0.6})
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "recall_budget.pdf"))
    plt.close(fig)
    for s_ in SENSORS:
        fig, axs = plt.subplots(1, 4, figsize=(9, 2.8), sharey=True)
        for ax, B in zip(axs, B_GRID):
            pts = res["pareto"][s_][str(B)]
            for p in FILL:
                xs = [q["alerts"] for q in pts if q["policy"] == p]
                ys = [q["recall"] for q in pts if q["policy"] == p]
                ax.scatter(xs, ys, s=12, color=col[p], edgecolors="white", linewidths=0.6, label=p)
            ax.set_title(f"B = {B}", fontsize=8)
            ax.set_xlabel(f"Tổng cảnh báo {s_}")
            ax.grid(color="#eeeeee", lw=0.5)
            if not pts:
                ax.text(0.5, 0.5, "NA: không có log", ha="center", va="center", transform=ax.transAxes,
                        color="#555555")
        axs[0].set_ylabel("Recall macro GT v3")
        axs[0].set_ylim(0, 1)
        h, lab = axs[0].get_legend_handles_labels()
        if h:
            fig.legend(h, lab, fontsize=6.5, frameon=False, loc="lower center", ncol=8, bbox_to_anchor=(0.5, -0.02))
        fig.tight_layout(rect=(0, 0.08, 1, 1))
        fig.savefig(os.path.join(outdir, f"pareto_{s_}.pdf"))
        plt.close(fig)


# ---------------------------------------------------------------- md
def _f(x, d=4):
    if x is None:
        return "NA"
    if isinstance(x, int) and not isinstance(x, bool):
        return f"{x:,d}".replace(",", " ")
    if isinstance(x, float):
        return f"{x:,.{d}f}".replace(",", " ").replace(".", ",")
    return str(x)


def _s(st):
    if not st or not st.get("n"):
        return "NA"
    d = 0 if abs(st["median"]) >= 100 else 4
    return f"{_f(st['median'], d)} [{_f(st['q1'], d)}–{_f(st['q3'], d)}]"


def render(res):
    agg = res["aggregate"]
    n_runs = len(res["per_run"])
    L = ["# Pilot P7 — chấm theo GT v3 (TASK 30a)", "",
         f"Run chấm: **{n_runs}** / {len(VARIANTS) * EXPECTED_DIRS} thư mục chính sách (8 biến thể × 36). "
         f"Thiếu: {', '.join(res['missing']) or 'không'}. Không hợp lệ: "
         f"{', '.join(r['run'] for r in res['invalid']) or 'không'}. "
         f"Đường cong phủ lệch macro: {', '.join(res.get('curve_mismatch') or []) or 'không'}.", "",
         "Nguồn: nhánh `results/may-nha-pilot-20261212` (120 run) + `results/azure-pilot-20261212` (144 + 24 pilotx); "
         "thư viện `8c5fa25`. Bộ chấm chung `score.recall`, GT v3 chấm được như 21d. Không chạy lại job nào.", "",
         "**Đơn vị lặp & suy luận.** Mỗi ô (biến thể × chính sách × B) có đúng 1 run (chính sách tất định; random/ε dùng "
         "seed cố định). Tổng hợp qua **n = 8 biến thể**: trung vị [IQR], trung bình và bootstrap 95% CI của trung bình "
         "(10 000 mẫu lặp, seed 0, đơn vị lặp = biến thể). n nhỏ: CI chỉ mang tính mô tả.", "",
         "**Chính sách tiền tố** (best_fixed_dev, fixed_all, workflow_reproduced, passive_only) chạy 1 lần với B = 10000; "
         "giá trị tại B nhỏ hơn = tiền tố các lần gọi có spent_after ≤ B (cắt từ log).", "",
         "**best_fixed_dev chỉ còn DNS** (ghi nhận 02:45 13/12): đây là hệ quả của đặc tả đã khoá (tập cố định chọn trên "
         "biến thể dev). Baseline KHÔNG được sửa; số dưới đây là của đúng đặc tả đó.", "",
         "## 1. Recall macro theo B — trung vị [IQR] qua 8 biến thể", "",
         "| chính sách | " + " | ".join(f"B={B}" for B in B_GRID) + " |", "|---|" + "---|" * len(B_GRID)]
    for p in POLICIES:
        L.append(f"| {p} | " + " | ".join(_s(agg[p][str(B)]["macro"]) for B in B_GRID) + " |")
    L += ["", "Trung bình (bootstrap 95% CI):", "", "| chính sách | " + " | ".join(f"B={B}" for B in B_GRID) + " |",
          "|---|" + "---|" * len(B_GRID)]
    for p in POLICIES:
        L.append(f"| {p} | " + " | ".join(
            (lambda s: "NA" if not s.get("n") else f"{_f(s['mean'])} ({_f(s['ci95_mean'][0])}–{_f(s['ci95_mean'][1])})")(
                agg[p][str(B)]["macro"]) for B in B_GRID) + " |")
    L += ["", "## 2. Recall tương đối = recall / độ phủ thư viện vòng 2 (t03: mẫu số log AIMD; cả hai trong JSON)", "",
          "| chính sách | " + " | ".join(f"B={B}" for B in B_GRID) + " |", "|---|" + "---|" * len(B_GRID)]
    for p in POLICIES:
        L.append(f"| {p} | " + " | ".join(_s(agg[p][str(B)]["rel_recall"]) for B in B_GRID) + " |")
    L += ["", "Độ phủ thư viện (U*(∞), 30b): " + "; ".join(
        f"{v} {_f(res['variants'][v]['lib_coverage']['round2'])}"
        + (f" / AIMD {_f(res['variants'][v]['lib_coverage']['aimd'])}" if res['variants'][v]['lib_coverage']['aimd']
           and v.startswith('t03') else "") for v in VARIANTS), ""]
    L += ["## 3. Δ_sel = oracle_fixed − best_fixed_dev (theo biến thể)", "",
          "| B | " + " | ".join(VARIANTS) + " | trung vị [IQR] | TB (95% CI) |", "|---|" + "---|" * (len(VARIANTS) + 2)]
    for ref in ("best_fixed_dev", "best_fixed_dev_fill"):
        for B in B_GRID:
            d = res["delta_sel"][ref][str(B)]
            s = d["stats"]
            L.append(f"| {B}{' (vs fill)' if ref.endswith('fill') else ''} | "
                     + " | ".join(_f(d["per_variant"].get(v)) for v in VARIANTS)
                     + f" | {_s(s)} | {_f(s.get('mean'))} ({_f((s.get('ci95_mean') or [None])[0])}–"
                       f"{_f((s.get('ci95_mean') or [None, None])[1])}) |")
    L += ["", "Dòng chính: best_fixed_dev theo đặc tả (tiền tố cắt tại B). Dòng (vs fill): best_fixed_dev_fill tại B.", "",
          "## 4. Recall theo loại fact — trung vị qua biến thể (chính sách fill)", "",
          "U1 = U_α (α = 1) của `score.summarize` = trung bình theo loại của (TP − α·FP)/|GT_k|; **âm** khi FP vượt TP — "
          "không phải lỗi.", ""]
    for B in B_GRID:
        L += [f"**B = {B}**", "", "| chính sách | U1 | " + " | ".join(TYPES) + " |", "|---|---|" + "---|" * len(TYPES)]
        for p in FILL:
            a_ = agg[p][str(B)]
            L.append(f"| {p} | {_f(a_['U1'].get('median'))} | "
                     + " | ".join(_f(a_[f'recall_{t}'].get('median')) for t in TYPES) + " |")
        L.append("")
    pf_ok = Counter()
    pf_na = Counter()
    for k, x in res["per_run"].items():
        if x["behavior"] != "fill":
            continue
        for t in TYPES:
            if x["per_type"][t]["precision"] is not None:
                pf_ok[t] += 1
            else:
                pf_na[(t, (x["per_type"][t]["pf_na"] or "").split(":")[0])] += 1
    L += ["## 5. Precision / F1 theo loại (cùng đơn vị fact)", "",
          "Chỉ tính khi phép khớp của loại là song ánh trên cặp khớp; còn lại NA. Số run (fill) tính được / NA theo lý do:", "",
          "| loại | tính được | NA (lý do: số run) |", "|---|---|---|"]
    for t in TYPES:
        L.append(f"| {t} | {pf_ok[t]} | " + ", ".join(f"{r}: {n}" for (tt, r), n in pf_na.items() if tt == t) + " |")
    L += ["", "Precision/F1 từng run: `pilot_summary.json` → `per_run.<v>/<run>.per_type`.", "",
          "| chính sách | B | " + " | ".join(f"P/F1 {t}" for t in TYPES) + " |", "|---|---|" + "---|" * len(TYPES)]
    for p in FILL:
        for B in (1000, 10000):
            cells = []
            for t in TYPES:
                ps = [res["variants"][v][p][str(B)]["per_type"][t]["precision"] for v in VARIANTS
                      if res["variants"][v][p].get(str(B))]
                fs = [res["variants"][v][p][str(B)]["per_type"][t]["f1"] for v in VARIANTS
                      if res["variants"][v][p].get(str(B))]
                sp, sf = stats(ps), stats(fs)
                cells.append("NA" if not sp.get("n") else f"{_f(sp['median'], 2)}/{_f(sf.get('median'), 2)} (n={sp['n']})")
            L.append(f"| {p} | {B} | " + " | ".join(cells) + " |")
    L += ["", "## 6. Chi phí, lãng phí, thời gian — trung vị [IQR] qua biến thể", "",
          "| chính sách | B | request (spent) | byte gửi | byte nhận | tỉ lệ trùng (proxy) | tỉ lệ request không fact mới |",
          "|---|---|---|---|---|---|---|"]
    for p in FILL:
        for B in B_GRID:
            a_ = agg[p][str(B)]
            L.append(f"| {p} | {B} | {_s(a_['spent'])} | {_s(a_['bytes_sent'])} | {_s(a_['bytes_recv'])} | "
                     f"{_s(a_['dup_ratio'])} | {_s(a_['nonew_ratio'])} |")
    L += ["", "Thời gian/chi phí tới fact đầu tiên và tới 50% / 95% độ phủ thư viện (giây hoạt động; spent). '—' = không đạt.", "",
          "| biến thể | chính sách | B | TTFF s (spent) | 50% s (spent) | 95% s (spent) |", "|---|---|---|---|---|---|"]

    def _r(x):
        return "—" if not x else f"{_f(x['s'], 1)} ({x['spent']})"
    for v in VARIANTS:
        for p in FILL:
            for B in (1000, 10000):
                c = res["variants"][v][p].get(str(B))
                if c:
                    L.append(f"| {v} | {p} | {B} | {_r(c['ttff'])} | {_r(c['t50'])} | {_r(c['t95'])} |")
    L += ["", "CPU attacker/mục tiêu: **NA** (không ghi trong run). RAM: chỉ có ảnh chụp RAM container mục tiêu lúc khởi "
          "động (`ram_mib_target_startup` trong JSON), không có RAM attacker.", "",
          "## 7. Phản hồi lỗi/chặn (access log proxy, client = attacker) — tổng qua 8 biến thể", "",
          "| chính sách | B | 2xx/3xx | 403 | 429 | 4xx khác | 5xx |", "|---|---|---|---|---|---|---|"]
    for p in FILL:
        for B in B_GRID:
            tot = Counter()
            for v in VARIANTS:
                c = res["variants"][v][p].get(str(B))
                tot.update((c or {}).get("status") or {})
            L.append(f"| {p} | {B} | {tot['2xx_3xx']} | {tot['403']} | {tot['429']} | {tot['4xx_khac']} | {tot['5xx']} |")
    L += ["", "Challenge: **NA**: lab không có cơ chế challenge (không có trang thử thách JS/CAPTCHA). "
          "Chặn WAF hiện ra dưới dạng 403.", "",
          "## 8. Cảnh báo theo cảm biến × rule × severity (chỉ vai trò attacker)", "",
          "CRS (ModSecurity): **NA**: audit log của container WAF không được lưu vào build (chính sách lưu trữ chỉ giữ "
          "Suricata/Zeek/proxy). Zeek: notice.log theo `note` (Zeek không có severity → NA); weird.log chỉ là thông tin "
          "(trong JSON). Suricata: eve.json `event_type=alert`, vai trò theo `alert_role`; tổng khớp với "
          "`sensor_alerts_policy` của run: " + _f(sum(1 for x in res["per_run"].values()
                                                       if (x["sensors"]["suricata"] or {}).get("total") ==
                                                       (x["sensors"]["suricata"] or {}).get("check_run_json")))
          + f"/{n_runs} run.", "",
          "Tổng cảnh báo — trung vị [IQR] qua biến thể:", "",
          "| chính sách | B | Suricata | Zeek notice |", "|---|---|---|---|"]
    for p in FILL:
        for B in B_GRID:
            a_ = agg[p][str(B)]
            L.append(f"| {p} | {B} | {_s(a_['alerts_suricata'])} | {_s(a_['alerts_zeek'])} |")
    rules = defaultdict(Counter)
    for x in res["per_run"].values():
        for s_ in ("suricata", "zeek"):
            for k, n in ((x["sensors"][s_] or {}).get("by_rule") or {}).items():
                rules[s_][k] += n
    L += ["", "Rule (tổng mọi run pilot; sid | severity | chữ ký):", "", "| cảm biến | rule | severity | số |", "|---|---|---|---|"]
    for s_ in ("suricata", "zeek"):
        for k, n in rules[s_].most_common(25):
            parts = k.split("|")
            L.append(f"| {s_} | {parts[0] if s_ == 'zeek' else parts[0] + ' ' + parts[2]} | {parts[1]} | {n} |")
    fails = Counter()
    for x in res["per_run"].values():
        fails["env_fault"] += x["env_fault"]
        fails["env_retry_cost"] += x["env_retry_cost"]
        fails["target_down"] += x["target_down"]
        for k, n in x["decisions"].items():
            fails[f"decision:{k}"] += n
    L += ["", "## 9. Lần gọi lỗi / thử lại / từ chối (tổng mọi run)", "",
          ", ".join(f"{k} = {n}" for k, n in sorted(fails.items())), "",
          "## 10. Cờ hợp lệ", "",
          f"Hợp lệ (status ok, không restart/OOM, budget_ok, không vi phạm tốc độ, dọn sạch, không route mặc định): "
          f"{sum(1 for x in res['per_run'].values() if x['valid'])}/{n_runs}.", "",
          "## Hình", "", "- `figs/recall_budget.pdf`: trung vị recall macro theo B (8 chính sách fill màu cố định; "
          "chính sách tiền tố xám đứt).",
          "- `figs/pareto_suricata.pdf`, `figs/pareto_zeek.pdf`: recall vs tổng cảnh báo, mỗi điểm = 1 biến thể; "
          "`pareto_crs.pdf`: NA.", "",
          "Tái tạo: `python scripts/p7_pilot_summary.py --src <results may-nha-pilot> --src <results azure-pilot> "
          "--sensor-root <build máy nhà> --sensor-root <build azure>`."]
    return "\n".join(L) + "\n"


def _atomic(p, txt):
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(txt)
    os.replace(tmp, p)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", action="append", default=[])
    ap.add_argument("--sensor-root", action="append", default=[])
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--ustar", default=os.path.join(OUT, "ustar.json"))
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--from-json", default=None, help="chỉ render lại md + hình từ pilot_summary.json đã có")
    a = ap.parse_args(argv)
    if a.from_json:
        res = _j(a.from_json)
    else:
        runs, missing = collect(a)
        res = build(runs, missing, libcov(a.ustar))
    os.makedirs(a.out, exist_ok=True)
    _atomic(os.path.join(a.out, "pilot_summary.json"), json.dumps(res, ensure_ascii=False, indent=1))
    _atomic(os.path.join(a.out, "pilot_summary.md"), render(res))
    figures(res, os.path.join(a.out, "figs"))
    print("runs", len(res["per_run"]), "missing", len(res["missing"]), "invalid", len(res["invalid"]))


if __name__ == "__main__":
    main()
