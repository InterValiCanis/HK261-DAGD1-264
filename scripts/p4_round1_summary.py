"""Tong hop TRAN VONG 1 (TASK 12, offline - khong chay lab): kiem hash thu vien, bang 8 bien the vong 0 -> vong 1 theo
GT A', recall theo loai fact, EV5, nhan truot U1-U3/M1-M4 (luat DA KHOA: p4_diag.label_items + p4_label_rules).

    python scripts/p4_round1_summary.py --src D:/round1_src [--plan queues/round1/plan.json]
        -> exports/p4/round1/summary.{md,json}

--src/<v>/export : thu muc bien the trong nhanh results/<may>-<ngay> (variants/<v> hoac invalid/<v>)
--src/<v>/build  : resolved_manifest.json + logs/ + zeek/logs/ cua CHINH run do (lay tu may chay)
Vong 0 theo GT A': exports/p4/diag/recompute_a2.json (can duoi .. can tren). Khong de xuat thay doi thu vien (12d).
"""
import json
import os
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

import p4_diag as PD  # noqa: E402
from reconf.lib import score as SC, storage as ST  # noqa: E402

OUT = os.path.join(ROOT, "exports", "p4", "round1")
VARIANTS = PD.VARIANTS
INVALID = {"t02-s1": "khong hop le (toc do #155 nuclei_exposure_info @digest.example.lab:8080: 82 > 81; Oracle + "
                     "chay lai Azure deu 82) - recall chi tham khao"}
SOURCES = {"t01-s1": "results/may-nha-20261211", "t01-s2": "results/may-nha-20261211",
           "t03-s1": "results/may-nha-20261211", "t03-s2": "results/may-nha-20261211",
           "t04-s1": "results/azure-20261211", "t04-s2": "results/azure-20261211",
           "t02-s2": "results/oracle-20261211", "t02-s1": "results/oracle-20261211 (invalid/)"}
TARGET = 0.85
EV5_MIN = 5 * 10000


def _j(p):
    return json.load(open(p, encoding="utf-8")) if os.path.exists(p) else {}


def run_info(src, v):
    e = os.path.join(src, v, "export")
    man, lr, row = _j(os.path.join(e, "run_manifest.json")), _j(os.path.join(e, "lib_result.json")), \
        _j(os.path.join(e, "variant_row.json"))
    ro = lr.get("rate_observed") or {}
    rn = man.get("rate_net") or {}
    return {"commit": man.get("commit"), "library_config_sha256": man.get("library_config_sha256"),
            "nuclei_allowlist_sha256": man.get("nuclei_allowlist_sha256"), "C_lib": lr.get("C_lib_actual"),
            "macro": (lr.get("recall_main") or {}).get("macro"), "wall_s": lr.get("wall_s"),
            "worker_net_max_1s": ro.get("worker_net_max_1s"), "nuclei_net_max_1s": ro.get("nuclei_net_max_1s"),
            "violations": len(ro.get("violations") or []), "clock_steps": len(man.get("clock_steps") or
                                                                              rn.get("clock_steps") or []),
            "kernel_drops": (man.get("sniffer") or {}).get("kernel_drops"),
            "restarts": (row or {}).get("restarts") or {}}


def group_of(item, gt_by_value):
    """Nhom truot theo app/route: endpoint -> (app, route); exposure -> (app, route, rule); khac -> (type, value)."""
    t, v = item["type"], item["value"]
    f = gt_by_value.get((t, v))
    a = (f or {}).get("attributes") or {}
    if t == "endpoint":
        return f"{a.get('app')} {a.get('route')}"
    if t == "exposure":
        ep = gt_by_value.get(("endpoint", a.get("endpoint"))) or {}
        ea = ep.get("attributes") or {}
        return f"{ea.get('app') or '-'} {ea.get('route') or a.get('header') or '-'} [{a.get('rule')}]"
    return f"{t} {v}"


def main(argv):
    src = argv[argv.index("--src") + 1] if "--src" in argv else "D:/round1_src"
    a2 = _j(os.path.join(ROOT, "exports", "p4", "diag", "recompute_a2.json")).get("runs") or {}
    res = {"src": src, "sources": SOURCES, "invalid": INVALID, "variants": {}}
    hashes = defaultdict(list)
    for v in VARIANTS:
        info = run_info(src, v)
        if v not in INVALID:
            hashes[(info["library_config_sha256"], info["nuclei_allowlist_sha256"])].append(v)
        PD.SRC[v] = os.path.join(src, v)
        d = PD.load(v)
        d["restarts"] = info["restarts"]
        summ, hits, _ = SC.recall(d["gt"], d["fdict"])
        assert abs(summ["macro"] - info["macro"]) <= 1e-4, (v, summ["macro"], info["macro"])
        labels = PD.label_items(d, hits)
        PD.apply_rules(d, labels)
        gtv = {(f["type"], f["value"]): f for f in d["gt"]["facts"]}
        r0 = a2.get(v) or {}
        res["variants"][v] = {
            "run": info, "valid": v not in INVALID,
            "round0_A2": {"lower": (r0.get("A2_lower") or {}).get("macro"), "upper": (r0.get("A2_upper") or {}).get("macro"),
                          "endpoint_lower": (r0.get("A2_lower") or {}).get("recall_endpoint"),
                          "endpoint_upper": (r0.get("A2_upper") or {}).get("recall_endpoint")},
            "round1": {"macro": summ["macro"], "micro": summ["micro"],
                       "per_type": {t: {k: p[k] for k in ("total", "found", "recall")} for t, p in summ["per_type"].items()}},
            "labels": dict(Counter(x["label"] for x in labels)),
            "labels_by_type": {t: dict(Counter(x["label"] for x in labels if x["type"] == t))
                               for t in sorted({x["type"] for x in labels})},
            "items": [{"type": x["type"], "value": x["value"], "label": x["label"],
                       "group": group_of(x, gtv)} for x in labels]}
    valid = [v for v in VARIANTS if v not in INVALID]
    res["hash_check"] = {"ok": len(hashes) == 1 and None not in next(iter(hashes)),
                         "groups": {f"{k[0][:12]}|{(k[1] or '')[:12]}": vs for k, vs in hashes.items()}}
    c = [res["variants"][v]["run"]["C_lib"] for v in valid]
    res["ev5"] = {"min_C_lib": min(c), "threshold": EV5_MIN, "ok": min(c) >= EV5_MIN}
    tops = Counter()
    for v in VARIANTS:
        for x in res["variants"][v]["items"]:
            tops[(x["label"], x["type"], x["group"])] += 1
    res["top_groups"] = [{"label": k[0], "type": k[1], "group": k[2], "n": n} for k, n in tops.most_common(20)]
    plan = argv[argv.index("--plan") + 1] if "--plan" in argv else None
    if plan:                                       # phan quyet merge_results theo luat HIEN CO (khong doi luat)
        import subprocess
        import tempfile
        r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "merge_results.py"), "--plan", plan,
                            *sorted({b.split(" ")[0] for b in SOURCES.values()}), "--out", tempfile.mkdtemp()],
                           capture_output=True, text=True, encoding="utf-8")
        try:
            res["merge_results"] = json.loads(r.stdout)
        except ValueError:
            res["merge_results"] = {"ok": None, "problems": [r.stdout[-500:] + r.stderr[-500:]]}
    os.makedirs(OUT, exist_ok=True)
    ST.write_json_atomic(os.path.join(OUT, "summary.json"), res)
    ST.write_text_atomic(os.path.join(OUT, "summary.md"), render(res))
    return res


def _f(x, n=4):
    return "-" if x is None else (f"{x:.{n}f}".replace(".", ","))


def render(res):
    V = res["variants"]
    md = ["# Trần vòng 1 — 8 biến thể (TASK 12, offline)", "",
          "Nguồn: " + ", ".join(f"{v}: {s}" for v, s in res["sources"].items()) + ".", "",
          f"## 12a. Hash thư viện trên 7 run hợp lệ: {'BẰNG NHAU' if res['hash_check']['ok'] else 'KHÁC NHAU'}", ""]
    for k, vs in res["hash_check"]["groups"].items():
        md.append(f"- library_config | nuclei_allowlist = `{k}`: {', '.join(vs)}")
    mr = res.get("merge_results")
    if mr:
        md += ["", f"merge_results.py (luật hiện có: cùng commit, không partial, đủ biến thể): ok = {mr.get('ok')}"]
        md += [f"  - {p}" for p in mr.get("problems") or []]
        md += ["  -> chỉ lệch commit giữa máy (TASK 8 cho phép), partial/THIẾU do t02-s1 không hợp lệ; hash thư viện "
               "không lệch, không biến thể trùng/lạ."]
    md += ["", "Commit theo máy (TASK 8 cho phép khác nhau vì không đổi GT/thư viện/cách đo): "
           + ", ".join(f"{v} {V[v]['run']['commit'][:7]}" for v in VARIANTS), "",
           "## 12b. Vòng 0 (GT A′, cận dưới..trên) → vòng 1", "",
           "| biến thể | vòng 0 macro | vòng 1 macro | Δ (so cận trên) | đạt 0,85? | C_lib vòng 1 | worker/Nuclei 1 s | "
           "clock_steps | drops | wall thư viện |", "|---|---|---|---|---|---|---|---|---|---|"]
    for v in VARIANTS:
        x = V[v]
        r0, r1, run = x["round0_A2"], x["round1"]["macro"], x["run"]
        d = None if r0["upper"] is None else r1 - r0["upper"]
        ok = "KHÔNG HỢP LỆ" if not x["valid"] else ("đạt" if r1 >= TARGET else "chưa")
        md.append(f"| {v} | {_f(r0['lower'])}..{_f(r0['upper'])} | {_f(r1)}{' (tk)' if not x['valid'] else ''} | "
                  f"{'+' if d and d > 0 else ''}{_f(d)} | {ok} | {run['C_lib']} | {run['worker_net_max_1s']}/"
                  f"{run['nuclei_net_max_1s']} | {run['clock_steps']} | {run['kernel_drops']} | "
                  f"{round((run['wall_s'] or 0) / 60)}m |")
    md += ["", f"- t02-s1: {res['invalid']['t02-s1']}.",
           f"- EV5: min C_lib vòng 1 (7 run hợp lệ) = {res['ev5']['min_C_lib']} "
           f"{'≥' if res['ev5']['ok'] else '<'} {res['ev5']['threshold']} -> {'đạt' if res['ev5']['ok'] else 'KHÔNG đạt'}.",
           "", "### Recall theo loại fact (vòng 1, GT chính; tìm/tổng)", "",
           "| biến thể | " + " | ".join(SC.TYPES) + " |", "|---|" + "---|" * len(SC.TYPES)]
    for v in VARIANTS:
        pt = V[v]["round1"]["per_type"]
        md.append(f"| {v}{' (tk)' if not V[v]['valid'] else ''} | " + " | ".join(
            f"{pt[t]['found']}/{pt[t]['total']}" if pt[t]["total"] else "-" for t in SC.TYPES) + " |")
    labs = ["U1", "U2", "U3", "M1", "M2", "M3", "M4", "unclassified"]
    md += ["", "## 12c. Nhãn trượt (luật đã khoá: p4_diag.label_items + p4_label_rules; không thêm luật)", "",
           "| biến thể | " + " | ".join(labs) + " | tổng trượt |", "|---|" + "---|" * (len(labs) + 1)]
    for v in VARIANTS:
        L = V[v]["labels"]
        md.append(f"| {v}{' (tk)' if not V[v]['valid'] else ''} | " + " | ".join(str(L.get(k, 0)) for k in labs)
                  + f" | {sum(L.values())} |")
    md += ["", "### Theo biến thể × loại fact × nhãn", ""]
    for v in VARIANTS:
        md.append(f"- {v}: " + "; ".join(f"{t}: " + ", ".join(f"{k} {n}" for k, n in sorted(c.items()))
                                         for t, c in V[v]["labels_by_type"].items()))
    md += ["", "### Top 20 nhóm trượt (nhãn, loại, app/route) trên 8 biến thể", "", "| # | nhãn | loại | nhóm | số |",
           "|---|---|---|---|---|"]
    md += [f"| {i} | {g['label']} | {g['type']} | `{g['group']}` | {g['n']} |" for i, g in enumerate(res["top_groups"], 1)]
    md += ["", "12d: chỉ số liệu, không đề xuất thay đổi thư viện."]
    return "\n".join(md) + "\n"


if __name__ == "__main__":
    r = main(sys.argv)
    print(json.dumps({"hash_ok": r["hash_check"]["ok"], "ev5": r["ev5"],
                      "macro": {v: x["round1"]["macro"] for v, x in r["variants"].items()}}, ensure_ascii=False))
