"""TASK 37a (bổ sung SV 15/12 ~11:15) — P/R/F1 theo loại fact trên lượt lặp 32c B=1000 và 32d, đặt cạnh pilot. OFFLINE.

Cùng GT v3, bộ khớp và luật khớp một-một (34d) như pilot (p7_pilot_summary.score_run). Nhãn: bổ sung sau pilot, đã xem dữ liệu.
Chính sách tiền tố (best_fixed_dev, fixed_all, workflow_reproduced): chấm cả lượt, B = 10000.

    python scripts/t37_prf.py <gốc kết quả> ...     # mỗi gốc có exports/p7/runs -> exports/kpi/prf_t37.{md,json}"""
import glob
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import gt_v3_21d as D21  # noqa: E402
import p7_pilot_summary as PS  # noqa: E402
from v2 import generate as gen  # noqa: E402

OUT = os.path.join(ROOT, "exports", "kpi", "prf_t37")
COLS = (("P", "precision_11"), ("R", "recall"), ("F1", "f1_11"))


def split_name(name):
    """'ucb_B1000_r2' -> ('32d', 'ucb_B1000'); 'random_fill_B1000_k3' -> ('32c', 'random_fill_B1000'); pilot -> (None, name)."""
    m = re.fullmatch(r"(.+)_(k\d+|r[12])", name)
    return (("32c" if m[2][0] == "k" else "32d"), m[1]) if m else (None, name)


def agg(rows):
    return {t: {c: PS.stats([r[t].get(k) for r in rows], n_boot=100) for c, k in COLS} for t in PS.TYPES}


def cell(s, total):
    f = lambda x: f"{x:.2f}".replace(".", ",")
    return "—" if not s["n"] else f"{f(s['median'])} [{f(s['q1'])}; {f(s['q3'])}]" + (f" (n={s['n']})" if s["n"] < total else "")


def render(res):
    md = ["# P/R/F1 theo loại fact trên lượt lặp, cạnh pilot (TASK 37a)", "",
          "**Bổ sung sau pilot, đã xem dữ liệu.** GT v3 và luật khớp một-một như mục 12 của `pilot_summary.md`. Mỗi ô: trung vị [tứ phân vị 1; 3].",
          "Pilot: 8 lượt (8 biến thể). 32c: 72 lượt (8 biến thể × 9 hạt giống). 32d: 16 lượt (8 biến thể × 2 lần lặp). "
          "Chính sách không có hậu tố B chạy một lần ở B = 10000. Dấu —: không lượt nào có giá trị.",
          "P không xác định khi lượt không dự đoán fact nào của loại đó; F1 không xác định khi P không xác định hoặc P = R = 0 (định nghĩa của pilot). "
          "Các lượt đó bị bỏ khỏi trung vị, ô ghi (n=…) là số lượt còn lại. Ở các ô có (n=…), F1 bị lệch CAO vì lượt không tìm được gì không được tính, còn P chỉ nói về các lượt có dự đoán; so phương pháp ở đó bằng R.", ""]
    for part, title in (("32c", "32c, B = 1000 (hạt giống k = 1–9)"), ("32d", "32d (chính sách tất định)")):
        md += [f"## {title}", ""]
        tab = res["tables"][part]
        for t in PS.TYPES:
            md += [f"### {t}", "", "| Phương pháp | lượt | P pilot | P lặp | R pilot | R lặp | F1 pilot | F1 lặp |", "|---|---:|---|---|---|---|---|---|"]
            for base, x in tab.items():
                md.append(f"| {base} | {x['n']} | " + " | ".join(f"{cell(x['pilot'][t][c], 8)} | {cell(x['repeat'][t][c], x['n'])}" for c, _ in COLS) + " |")
            md.append("")
    md += [f"Đầu vào: attacker_facts.json của {sum(res['n_runs'].values())} lượt, băm nối sha256 {res['facts_sha256_concat']}.", ""]
    return "\n".join(md)


def main(roots):
    gtc = {v: D21.scorer_gt(D21.load_v3(os.path.join(ROOT, "exports", "gt_v3", "may-nha"), v)[0],
                            gen.resolve(v.split("-s")[0], int(v.split("-s")[1]))) for v in D21.VARIANTS}
    pilot = json.load(open(os.path.join(ROOT, "exports", "p7", "pilot_summary.json"), encoding="utf-8"))["per_run"]
    got, h, seen = {"32c": {}, "32d": {}}, hashlib.sha256(), set()
    for r in roots:
        for d in sorted(glob.glob(os.path.join(r, "exports", "p7", "runs", "*", "*"))):
            v, name = d.replace("\\", "/").split("/")[-2:]
            part, base = split_name(name)
            if part is None or not os.path.exists(os.path.join(d, "run.json")) or (v, name) in seen:
                continue
            seen.add((v, name))
            h.update(open(os.path.join(d, "attacker_facts.json"), "rb").read())
            got[part].setdefault(base, []).append((v, PS.score_run(d, v, gtc, [], [])["per_type"]))
    res = {"label": "bo sung sau pilot, da xem du lieu", "n_runs": {k: sum(map(len, x.values())) for k, x in got.items()},
           "facts_sha256_concat": h.hexdigest(), "tables": {}}
    for part in got:
        res["tables"][part] = {base: {"n": len(rows), "repeat": agg([x for _, x in rows]),
                                      "pilot": agg([pilot[f"{v}/{base}"]["per_type"] for v in sorted({v for v, _ in rows})])}
                               for base, rows in sorted(got[part].items())}
    write(res)


def write(res):
    for ext, txt in (("json", json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True)), ("md", render(res))):
        with open(f"{OUT}.{ext}", "w", encoding="utf-8", newline="\n") as fh:
            fh.write(txt)
    print(res["n_runs"])


if __name__ == "__main__":
    if sys.argv[1:] == ["--render"]:                  # chi in lai bang .md tu .json da co
        write(json.load(open(OUT + ".json", encoding="utf-8")))
    else:
        main(sys.argv[1:])
