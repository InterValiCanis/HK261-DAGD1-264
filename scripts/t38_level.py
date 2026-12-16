"""TASK 38: 32c ở một mức B (2500/5000/10000), hạt giống k = 1..9 của eps_greedy và random_fill, k = 0 là lượt pilot. OFFLINE.
Bổ sung sau pilot. Recall/fact/chi phí/request/cảnh báo gộp mọi máy; thời gian/CPU/RAM tách theo loại máy.

    python scripts/t38_level.py --b 2500 --runs <máy>=<gốc có exports/p7/runs> ... --raw <gốc có build/> ... [--partial]
Chấm dần: lượt đã có trong JSON thì không chấm lại. Thiếu lượt thì dừng, trừ khi có --partial (không ghi .md)."""
import argparse
import glob
import json
import os
import re
import statistics as S
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import p32b_summary as P32  # noqa: E402
import p7_pilot_summary as PS  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402
from t37_seeds import boot  # noqa: E402

POL = ("eps_greedy", "random_fill")
KIND = {"azure": "Intel 8272CL (VM)", "azure2": "Intel 8272CL (VM)", "azure3": "Intel 8272CL (VM)",
        "azure4": "AMD EPYC 7763 (VM)", "may-nha": "Intel i5-11320H (máy nhà)"}


def c(x, nd=4, sign=False):
    return "—" if x is None else f"{x:{'+' if sign else ''}.{nd}f}".replace(".", ",")


def med(xs, nd=0):
    xs = [x for x in xs if x is not None]
    return c(S.median(xs), nd) if xs else "—"


def seeds(tab):
    """tab[v] = [k0..k9]; biến thể giữ cố định, khoảng tin cậy lấy mẫu lại theo hạt giống."""
    byk = [S.mean(tab[v][k] for v in PS.VARIANTS) for k in range(10)]
    return {"by_k": [round(x, 4) for x in byk], "k0": round(byk[0], 4), "mean": round(S.mean(byk), 4), "sd": round(S.stdev(byk), 4),
            "min": round(min(byk), 4), "max": round(max(byk), 4), "ci95_boot": boot(byk), "rank_k0": 1 + sum(x < byk[0] for x in byk),
            "per_variant": {v: {"k0": tab[v][0], "mean": round(S.mean(tab[v]), 4), "sd": round(S.stdev(tab[v]), 4),
                                "min": min(tab[v]), "max": max(tab[v])} for v in PS.VARIANTS}}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--b", type=int, required=True)
    ap.add_argument("--runs", action="append", required=True)
    ap.add_argument("--raw", action="append", required=True)
    ap.add_argument("--partial", action="store_true")
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    out = a.out or os.path.join(ROOT, "exports", "p7", f"supp32c_b{a.b}_seeds")
    expect = {f"{v}/{p}_B{a.b}_k{k}" for v in PS.VARIANTS for p in POL for k in range(1, 10)}
    rows = PS._j(out + ".json")["runs"] if os.path.exists(out + ".json") else {}
    gtc, seen = {}, set()
    for v in PS.VARIANTS:
        t, s = v.split("-s")
        m = PS.gen.resolve(t, int(s))
        g3, _ = PS.D21.load_v3(a.v3, v)
        assert PS.gen.manifest_hash(m) == g3["manifest_sha256"], v
        gtc[v] = PS.D21.scorer_gt(g3, m)
    for spec in a.runs:
        mach, root = spec.split("=", 1)
        assert mach in KIND, mach
        for d in sorted(glob.glob(os.path.join(root, "exports", "p7", "runs", "*", f"*_B{a.b}_k[1-9]"))):
            v, name = os.path.basename(os.path.dirname(d)), os.path.basename(d)
            k = f"{v}/{name}"
            if k not in expect or not os.path.exists(os.path.join(d, "run_manifest.json")):
                continue
            assert k not in seen, f"trùng {k}"
            seen.add(k)
            if k in rows:
                assert rows[k]["machine"] == mach, k
                continue
            x, man = PS.score_run(d, v, gtc, a.raw, a.raw), PS._j(os.path.join(d, "run_manifest.json"))
            run = PS._j(os.path.join(d, "run.json"))
            suri = x["sensors"]["suricata"] or {}
            rows[k] = {"machine": mach, "valid": x["valid"], "valid_parts": x["valid_parts"], "footprint_valid": man.get("footprint_valid"),
                       "waf": any("waf" in str(n) for n in (run.get("containers") or {})),
                       "macro": x["macro"], "micro": x["micro"], "spent": x["spent"], "n_invocations": x["n_invocations"], "wall_s": x["wall_s"],
                       "bytes": x["bytes"], "proxy": x["proxy"], "measure": P32.measure(d), "suricata": suri.get("by_group"), "suricata_total": suri.get("total")}
            print(k, mach, x["macro"], x["valid"], flush=True)
            if len(rows) % 10 == 0:
                ST.write_json_atomic(out + ".json", {"B": a.b, "partial": True, "runs": rows})
    absent = sorted(expect - set(rows))
    print(f"{len(rows)}/{len(expect)} lượt, thiếu {len(absent)}")
    if absent:
        ST.write_json_atomic(out + ".json", {"B": a.b, "partial": True, "runs": rows})
        return 0 if a.partial else 1
    pilot = PS._j(os.path.join(ROOT, "exports", "p7", "pilot_summary.json"))["per_run"]
    sm = {}
    for met in ("macro", "micro"):
        sm[met] = {p: seeds({v: [pilot[f"{v}/{p}_B{a.b}"][met]] + [rows[f"{v}/{p}_B{a.b}_k{k}"][met] for k in range(1, 10)] for v in PS.VARIANTS}) for p in POL}
    byk = {p: sm["macro"][p]["by_k"] for p in POL}
    d = [x - y for x, y in zip(byk["eps_greedy"], byk["random_fill"])]
    diff = {"by_k": [round(x, 4) for x in d], "mean": round(S.mean(d), 4), "ci95_boot": boot(d), "positive": sum(x > 0 for x in d)}
    for r in rows.values():
        r["fields"] = {"cpu": r["measure"]["attacker_cpu_mean_pct"] is not None, "ram": r["measure"]["attacker_ram_max_mib"] is not None,
                       "crs": (r["measure"]["crs_tx"] is not None) if r["waf"] else None, "bytes": r["bytes"] is not None, "errors": r["proxy"] is not None}
        r["complete"] = all(x is not False for x in r["fields"].values())
    bad = {k: [f for f, o in r["valid_parts"].items() if not o] for k, r in sorted(rows.items()) if not r["valid"]}
    nofp = [k for k, r in sorted(rows.items()) if r["footprint_valid"] is not True]
    miss = {k: [f for f, o in r["fields"].items() if o is False] for k, r in sorted(rows.items()) if not r["complete"]}
    ST.write_json_atomic(out + ".json", {"B": a.b, "partial": False, "label": "bổ sung sau pilot", "summary": sm, "eps_minus_random": diff, "invalid": bad,
                                         "footprint_invalid": nofp, "measure_missing": miss, "runs": rows})
    B = f"{a.b}"
    L = [f"# 32c B={B}: đối chiếu hạt giống (eps_greedy, random_fill)", "",
         "**Bổ sung sau pilot, đã xem dữ liệu.** Recall theo GT v3, trung bình 8 biến thể dev; k = 0 là lượt pilot, k = 1–9 chạy thêm (TASK 38).",
         "Khoảng tin cậy: bootstrap 10 000 lần trên 10 hạt giống (biến thể giữ cố định).", "",
         f"Lượt: {len(rows)}/144; hợp lệ {len(rows) - len(bad)}/{len(rows)}; đủ trường số đo {len(rows) - len(miss)}/{len(rows)}; footprint không hợp lệ: {', '.join(nofp) or 'không có'}."
         + (" Lượt không hợp lệ: " + "; ".join(f"{k} ({', '.join(x)})" for k, x in bad.items()) + "." if bad else ""), ""]
    for met in ("macro", "micro"):
        L += [f"## Recall {met}", "", "| Phương pháp | pilot (k=0) | trung bình 10 hạt giống | SD | nhỏ nhất–lớn nhất | KTC 95 % | thứ hạng của k=0 (1 = thấp nhất) |", "|---|---:|---:|---:|---|---|---:|"]
        for p in POL:
            x = sm[met][p]
            L.append(f"| {p} | {c(x['k0'])} | {c(x['mean'])} | {c(x['sd'])} | {c(x['min'])}–{c(x['max'])} | {c(x['ci95_boot'][0])}–{c(x['ci95_boot'][1])} | {x['rank_k0']}/10 |")
        L.append("")
    L += [f"eps_greedy − random_fill (macro, ghép theo k): trung bình {c(diff['mean'], 4, True)}, KTC 95 % {c(diff['ci95_boot'][0], 4, True)} đến {c(diff['ci95_boot'][1], 4, True)}; "
          f"dương ở {diff['positive']}/10 hạt giống.", "", "## Theo biến thể (macro)", "",
          "| Biến thể | Máy | eps_greedy: k0 / TB ± SD (min–max) | random_fill: k0 / TB ± SD (min–max) |", "|---|---|---|---|"]
    for v in PS.VARIANTS:
        ms = sorted({r["machine"] for k, r in rows.items() if k.startswith(v + "/")})
        cell = [f"{c(x['k0'])} / {c(x['mean'])} ± {c(x['sd'])} ({c(x['min'])}–{c(x['max'])})" for x in (sm["macro"][p]["per_variant"][v] for p in POL)]
        L.append(f"| {v} | {', '.join(ms)} | {cell[0]} | {cell[1]} |")
    L += ["", "## Chi phí, request, cảnh báo (gộp mọi máy, trung vị 72 lượt k = 1–9)", "",
          "CRS chỉ tính lượt có WAF (t01, t02)." + (f" Chi phí tính mọi lượt; các cột còn lại loại {len(nofp)} lượt có bước nhảy đồng hồ: {', '.join(nofp)}." if nofp else ""), "", "| Phương pháp | Chi phí | Request qua proxy | Gửi (MB) | Nhận (MB) | Suricata | CRS ghi / chặn | 403 | 429 | 5xx |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for p in POL:
        al = [r for k, r in rows.items() if f"/{p}_" in k]
        rs = [r for r in al if r["footprint_valid"] is True]           # dấu vết: loại lượt có bước nhảy đồng hồ; chi phí: mọi lượt
        st = lambda z: med([(r["proxy"] or {"status": {}})["status"].get(z, 0) for r in rs])  # noqa: E731,B023
        w = [r for r in rs if r["waf"]]
        L.append(f"| {p} | {med([r['spent'] for r in al])} | {med([r['proxy']['n'] for r in rs if r['proxy']])} | {med([r['bytes']['sent'] / 1e6 for r in rs if r['bytes']], 2)} | "
                 f"{med([r['bytes']['recv'] / 1e6 for r in rs if r['bytes']], 2)} | {med([r['suricata_total'] for r in rs])} | {med([r['measure']['crs_tx'] for r in w])} / {med([r['measure']['crs_blocked'] for r in w])} | "
                 f"{st('403')} | {st('429')} | {st('5xx')} |")
    L += ["", "## Thời gian, CPU, RAM theo loại máy (trung vị)", "",
          "Các loại máy không chạy cùng tập biến thể (xem cột Biến thể), nên chênh lệch giữa các hàng gồm cả khác biệt biến thể, không phải chỉ do máy.", "",
          "| Phương pháp | Loại máy | Biến thể | Lượt | Thời gian (s) | CPU TB công cụ (%) | RAM đỉnh công cụ (MiB) |", "|---|---|---|---:|---:|---:|---:|"]
    for p in POL:
        for kd in dict.fromkeys(KIND.values()):
            rs = {k: r for k, r in rows.items() if f"/{p}_" in k and KIND[r["machine"]] == kd and r["footprint_valid"] is True}
            if rs:
                L.append(f"| {p} | {kd} | {', '.join(sorted({k.split('/')[0] for k in rs}))} | {len(rs)} | {med([r['wall_s'] for r in rs.values()])} | "
                         f"{med([r['measure']['attacker_cpu_mean_pct'] for r in rs.values()], 1)} | {med([r['measure']['attacker_ram_max_mib'] for r in rs.values()])} |")
    L += ["", "## Từng lượt", "", "| Lượt | Máy | Macro | Micro | Chi phí | Thời gian (s) | CPU (%) | RAM (MiB) | Hợp lệ |", "|---|---|---:|---:|---:|---:|---:|---:|---|"]
    for k, r in sorted(rows.items(), key=lambda z: (z[0].split("_k")[0], int(re.search(r"_k(\d+)$", z[0]).group(1)))):
        m = r["measure"]
        L.append(f"| {k} | {r['machine']} | {c(r['macro'])} | {c(r['micro'])} | {r['spent']} | {c(r['wall_s'], 0)} | {c(m['attacker_cpu_mean_pct'], 1)} | {c(m['attacker_ram_max_mib'], 0)} | {('có' if r['footprint_valid'] is True else 'chỉ recall, chi phí') if r['valid'] else 'KHÔNG'} |")
    ST.write_text_atomic(out + ".md", "\n".join(L) + "\n")
    print(out + ".md", "hợp lệ", len(rows) - len(bad), "footprint không hợp lệ", len(nofp), "thiếu số đo", len(miss))
    return 0


if __name__ == "__main__":
    sys.exit(main())
