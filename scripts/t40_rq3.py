"""TASK 40: RQ3 trên dữ liệu đã có, họ chính sách cố định, tách theo luật dừng. OFFLINE, không chạy lab. Bổ sung sau pilot, đã xem dữ liệu.

Định nghĩa như báo cáo v8, mục "Phân biệt hai cấp lựa chọn chính sách" (trọng số đều theo topology, rồi đều theo hạt giống trong topology):
  L_chung = max_pi TB_t TB_s v;  L_topo = TB_t max_pi TB_s v;  L_bien_the = TB_t TB_s max_pi v.
Bỏ-một-hạt-giống: chọn trên seed này, chấm trên seed kia, trung bình hai chiều; cả lựa chọn theo topology lẫn lựa chọn chung.
Hòa điểm: lấy chính sách đứng trước theo thứ tự liệt kê; ghi khoảng giá trị theo mọi cách phá hòa.

    python scripts/t40_rq3.py -> exports/p7/t40_rq3.{md,json}"""
import hashlib
import itertools
import json
import os
import statistics as S
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import p7_pilot_summary as PS  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

BS = (1000, 2500, 5000, 10000)
TOPO = ("t01", "t02", "t03", "t04")
SEED = (1, 2)
FAM = {"tiền tố": ("passive_only", "fixed_all", "best_fixed_dev", "workflow_reproduced"),
       "lấp đầy": ("best_fixed_dev_fill",),
       "profile 32b": ("fixed_low", "fixed_default", "fixed_aggressive")}
EPS = 1e-9


def levels(v, pols):
    """v[(t, s, pi)] -> ba mức trong mẫu và lựa chọn."""
    bar = {(t, p): S.mean(v[t, s, p] for s in SEED) for t in TOPO for p in pols}
    com = {p: S.mean(bar[t, p] for t in TOPO) for p in pols}
    pc = max(pols, key=lambda p: (round(com[p], 9), -pols.index(p)))
    pt = {t: max(pols, key=lambda p: (round(bar[t, p], 9), -pols.index(p))) for t in TOPO}
    return {"L_chung": com[pc], "L_topo": S.mean(bar[t, pt[t]] for t in TOPO),
            "L_bien_the": S.mean(max(v[t, s, p] for p in pols) for t in TOPO for s in SEED),
            "pi_chung": pc, "pi_topo": pt, "ties_topo": {t: [p for p in pols if abs(bar[t, p] - bar[t, pt[t]]) < EPS] for t in TOPO},
            "bar": {f"{t}/{p}": round(x, 4) for (t, p), x in bar.items()}}


def loso(v, pols):
    """Chọn trên seed a, chấm trên seed b; trả trung bình hai chiều và khoảng theo cách phá hòa."""
    topo, com, pick = [], [], {}
    lo, hi = [], []
    for a, b in ((1, 2), (2, 1)):
        pt = {}
        for t in TOPO:
            best = max(v[t, a, p] for p in pols)
            tie = [p for p in pols if best - v[t, a, p] < EPS]
            pt[t] = tie[0]
            e = [v[t, b, p] for p in tie]
            topo.append(e[0])
            lo.append(min(e))
            hi.append(max(e))
        m = {p: S.mean(v[t, a, p] for t in TOPO) for p in pols}
        tie = [p for p in pols if max(m.values()) - m[p] < EPS]
        com.append(S.mean(v[t, b, tie[0]] for t in TOPO))
        pick[f"chọn seed {a}, chấm seed {b}"] = {"topo": pt, "chung": tie[0], "hoa_chung": tie}
    return {"L_topo": S.mean(topo), "L_topo_range_ties": [S.mean(lo), S.mean(hi)], "L_chung": S.mean(com), "diff": S.mean(topo) - S.mean(com), "pick": pick}


def main():
    roots = ["D:/wt_pkg_home", "D:/wt_pkg_azure"]
    inp = {}

    def h(p):
        inp[os.path.relpath(p, ROOT).replace("\\", "/") if os.path.splitdrive(p)[0].lower() == os.path.splitdrive(ROOT)[0].lower() and os.path.abspath(p).startswith(ROOT) else p.replace("\\", "/")] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    ps = os.path.join(ROOT, "exports", "p7", "pilot_summary.json")
    s32 = os.path.join(ROOT, "exports", "p7", "supp32b_summary.json")
    pilot, p32 = PS._j(ps), PS._j(s32)["per_run"]
    h(ps)
    h(s32)
    val = {}
    for t, s in itertools.product(TOPO, SEED):
        vn = f"{t}-s{s}"
        m = PS.gen.resolve(t, s)
        g3, _ = PS.D21.load_v3(os.path.join(ROOT, "exports", "gt_v3", "may-nha"), vn)
        assert PS.gen.manifest_hash(m) == g3["manifest_sha256"], vn
        gtc = {vn: PS.D21.scorer_gt(g3, m)}
        for r_, _, fs in os.walk(os.path.join(ROOT, "exports", "gt_v3", "may-nha", vn)):
            for f in sorted(fs):
                h(os.path.join(r_, f))
        for p in FAM["tiền tố"]:
            d = PS._find(roots, os.path.join("exports", "p7", "runs", vn, p))
            x = PS.score_run(d, vn, gtc, roots, roots)
            assert x["valid"] and abs(x["macro"] - pilot["per_run"][f"{vn}/{p}"]["macro"]) < EPS, (vn, p)
            for f in ("policy_log.jsonl", "attacker_facts.json", "policy_result.json"):
                h(os.path.join(d, f))
            for B in BS:
                val[B, t, s, p] = PS.at_budget(x, B)[0]
        for B in BS:
            val[B, t, s, "best_fixed_dev_fill"] = pilot["per_run"][f"{vn}/best_fixed_dev_fill_B{B}"]["macro"]
            for p in FAM["profile 32b"]:
                val[B, t, s, p] = p32[f"{vn}/{p}"]["at_B"][str(B)][0]
    # đối chiếu với trung vị đã công bố của pilot
    for p in FAM["tiền tố"]:
        for B in BS:
            got, pub = S.median(val[B, t, s, p] for t in TOPO for s in SEED), pilot["aggregate"][p][str(B)]["macro"]["median"]
            assert abs(got - pub) < 1.01e-4, (p, B, got, pub)
    res = {"label": "bổ sung sau pilot, đã xem dữ liệu", "values": {f"B{B}/{t}-s{s}/{p}": x for (B, t, s, p), x in val.items()}, "groups": {}, "inputs_sha256": inp}
    n4 = lambda x, sg="": f"{x:{sg}.4f}".replace(".", ",")  # noqa: E731
    L = ["# TASK 40: RQ3 trên dữ liệu đã có, họ chính sách cố định", "",
         "**Bổ sung sau pilot, đã xem dữ liệu.** 4 topology dev × 2 hạt giống, mỗi chính sách 1 lượt mỗi biến thể; recall macro, GT v3; trọng số đều theo topology. Không chạy lab mới.", "",
         "Định nghĩa L_chung, L_topo, L_biến_thể theo báo cáo v8. \"Trong mẫu\": chọn và chấm trên cùng dữ liệu, nên L_topo − L_chung luôn ≥ 0 và lạc quan. "
         "\"Bỏ một hạt giống\" (BMHG): chọn trên hạt giống này, chấm trên hạt giống kia, trung bình hai chiều, áp dụng cho cả hai cấp chọn; chênh lệch có thể âm.", ""]
    for g, pols in FAM.items():
        res["groups"][g] = {}
        L += [f"## Nhóm {g}: {', '.join(pols)}", ""]
        if len(pols) == 1:
            L += ["Nhóm chỉ có một chính sách nên ba mức bằng nhau theo định nghĩa; chênh lệch 0 ở đây **không phải** bằng chứng rằng chọn theo topology vô ích.", "",
                  "| B | L_chung = L_topo |", "|---:|---:|"]
        else:
            L += ["| B | L_chung | L_topo | L_biến_thể | L_topo − L_chung (trong mẫu) | L_chung BMHG | L_topo BMHG | L_topo − L_chung (BMHG) |", "|---:|---:|---:|---:|---:|---:|---:|---:|"]
        ch = []
        for B in BS:
            v = {(t, s, p): val[B, t, s, p] for t in TOPO for s in SEED for p in pols}
            a, o = levels(v, pols), loso(v, pols)
            assert a["L_chung"] <= a["L_topo"] + EPS <= a["L_bien_the"] + 2 * EPS
            res["groups"][g][str(B)] = {"trong_mau": a, "bo_mot_hat_giong": o, "diff_trong_mau": a["L_topo"] - a["L_chung"]}
            if len(pols) == 1:
                L.append(f"| {B} | {n4(a['L_chung'])} |")
                continue
            r = o["L_topo_range_ties"]
            tie = f" [{n4(r[0])}–{n4(r[1])} tùy phá hòa]" if r[1] - r[0] > EPS else ""
            L.append(f"| {B} | {n4(a['L_chung'])} | {n4(a['L_topo'])} | {n4(a['L_bien_the'])} | {n4(a['L_topo'] - a['L_chung'], '+')} | {n4(o['L_chung'])} | {n4(o['L_topo'])}{tie} | {n4(o['diff'], '+')} |")
            row = [(" = ".join(a["ties_topo"][t])) for t in TOPO]
            diff = {t: sorted({o["pick"][k]["topo"][t] for k in o["pick"]}) for t in TOPO}
            ch.append(f"| {B} | {a['pi_chung']} | " + " | ".join(row) + " | " + (", ".join(t for t in TOPO if len(diff[t]) > 1) or "không") + " |")
        if ch:
            L += ["", "Chính sách được chọn (trong mẫu; dấu = là hòa điểm):", "", "| B | Chung | t01 | t02 | t03 | t04 | Topology mà hai hạt giống chọn khác nhau |", "|---:|---|---|---|---|---|---|"] + ch
        L.append("")
    L += ["## Giới hạn", "",
          "- Chỉ 4 topology dev, 2 hạt giống, 1 lượt mỗi ô: không tính khoảng tin cậy và không suy ra topology mới.",
          "- Không trộn ba nhóm: luật dừng khác nhau. Ba profile 32b cũng chạy kiểu tiền tố (dừng khi hành động kế vượt ngân sách) nhưng khác cách dựng và cường độ nên để riêng.",
          "- `best_fixed_dev` và `best_fixed_dev_fill` dùng thứ tự dựng kiểu bỏ-một-topology từ dữ liệu dev, nên thứ tự hành động khác nhau giữa các topology; ở đây mỗi tên được coi là một chính sách.",
          "- Kết quả chỉ trả lời RQ3 trong tám biến thể phát triển.", "",
          f"Đầu vào: {len(inp)} tệp, sha256 từng tệp ở `t40_rq3.json` (inputs_sha256). Trung vị tại B của nhóm tiền tố tính lại khớp bảng pilot (16/16 ô)."]
    ST.write_json_atomic(os.path.join(ROOT, "exports", "p7", "t40_rq3.json"), res)
    ST.write_text_atomic(os.path.join(ROOT, "exports", "p7", "t40_rq3.md"), "\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
