"""TASK 13a: tuan thu ngan sach cua 7 run hop le vong 1 (offline, chi doc lib_result/run_manifest).

    python scripts/p4_budget_compliance.py --src D:/round1_src   -> exports/p4/round1/budget_compliance.{md,json}

Theo action (gop 7 run): so lan goi, tong chi phi thuc, tong c_max, max(actual/c_max) (= max_ratio cua lib_result),
so vi pham (actual > c_max). Moi run: tong don vi do theo action (C_lib_actual) va tong don vi phia mang theo giay
(run_manifest.rate_net.per_second) - hai dai luong khong dong nhat (per_second = max(SYN, HTTP) + DNS moi giay; file su
kien goc da xoa khi dong goi) nen KHONG tru de suy ra don vi "khong quy cho action"; chi bao canh nhau.
"""
import json
import os
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.lib import storage as ST  # noqa: E402

VALID = ["t01-s1", "t01-s2", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2"]
OUT = os.path.join(ROOT, "exports", "p4", "round1", "budget_compliance")


def main(argv):
    src = argv[argv.index("--src") + 1] if "--src" in argv else "D:/round1_src"
    agg = defaultdict(lambda: {"n": 0, "actual": 0, "c_max": 0, "max_ratio": 0.0, "violations": 0, "runs": 0})
    runs = {}
    for v in VALID:
        e = os.path.join(src, v, "export")
        lr = json.load(open(os.path.join(e, "lib_result.json"), encoding="utf-8"))
        man = json.load(open(os.path.join(e, "run_manifest.json"), encoding="utf-8"))
        log = [json.loads(x) for x in open(os.path.join(e, "lib_log.jsonl"), encoding="utf-8") if x.strip()]
        viol_log = [(x["i"], x["action"], x["actual"], x["c_max"]) for x in log
                    if x.get("decision") == "ok" and x.get("actual") is not None and x["actual"] > x["c_max"]]
        for a, p in (lr.get("per_action") or {}).items():
            g = agg[a]
            g["n"] += p.get("n") or 0
            g["actual"] += p.get("actual") or 0
            g["c_max"] += sum(x["c_max"] for x in log if x.get("action") == a and x.get("decision") == "ok")
            g["max_ratio"] = max(g["max_ratio"], p.get("max_ratio") or 0.0)
            g["violations"] += p.get("violations") or 0
            g["runs"] += 1
        runs[v] = {"C_lib_actual": lr.get("C_lib_actual"), "C_lib_cmax": lr.get("C_lib_cmax"),
                   "n_invocations": lr.get("n_invocations"), "violations_log": viol_log,
                   "net_units_per_second_sum": sum((man.get("rate_net") or {}).get("per_second", {}).get("units", []))}
    tot = {"n": sum(g["n"] for g in agg.values()), "actual": sum(g["actual"] for g in agg.values()),
           "c_max": sum(g["c_max"] for g in agg.values()), "violations": sum(g["violations"] for g in agg.values()),
           "max_ratio": max(g["max_ratio"] for g in agg.values())}
    rep = {"runs": runs, "per_action": dict(sorted(agg.items())), "total": tot,
           "violations_log": sum(len(r["violations_log"]) for r in runs.values())}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    md = ["# Tuân thủ ngân sách — 7 run hợp lệ vòng 1 (TASK 13a)", "",
          "| action | số lần gọi | Σ chi phí thực | Σ c_max | max actual/c_max | vi phạm (actual > c_max) |",
          "|---|---|---|---|---|---|"]
    md += [f"| {a} | {g['n']} | {g['actual']} | {g['c_max']} | {g['max_ratio']:.3f} | {g['violations']} |"
           for a, g in rep["per_action"].items()]
    md += [f"| **tổng** | {tot['n']} | {tot['actual']} | {tot['c_max']} | {tot['max_ratio']:.3f} | {tot['violations']} |",
           "", f"Kiểm lại từ lib_log (actual > c_max ở từng lần gọi): {rep['violations_log']} vi phạm.", "",
           "| run | C_lib thực | C_lib c_max | lần gọi | Σ đơn vị phía mạng theo giây (không đồng nhất) |", "|---|---|---|---|---|"]
    md += [f"| {v} | {r['C_lib_actual']} | {r['C_lib_cmax']} | {r['n_invocations']} | {r['net_units_per_second_sum']} |"
           for v, r in runs.items()]
    over = {v: r for v, r in runs.items() if r["net_units_per_second_sum"] > 1.05 * (r["C_lib_actual"] or 0)}
    rep["net_exceeds_attributed"] = {v: r["net_units_per_second_sum"] - r["C_lib_actual"] for v, r in over.items()}
    if over:
        md += ["", "CẢNH BÁO (chưa điều tra): Σ đơn vị phía mạng theo giây VƯỢT C_lib đo theo action > 5% ở: " +
               ", ".join(f"{v} (+{r['net_units_per_second_sum'] - r['C_lib_actual']}, "
                         f"{(r['net_units_per_second_sum'] / r['C_lib_actual'] - 1) * 100:.0f}%)" for v, r in over.items())
               + ". Có thể là đơn vị ngoài cửa sổ action hoặc khác cách đếm; cần file sự kiện để tách (đã xoá khi đóng gói)."]
    md += ["", "Đơn vị phía mạng 'không quy cho action nào': KHÔNG tách được từ dữ liệu đã lưu (file sự kiện sniffer xoá khi "
           "đóng gói; chỉ còn biểu đồ theo giây với đơn vị max(SYN,HTTP)+DNS/giây, khác cách đếm theo action) -> chỉ báo "
           "cạnh nhau, không trừ."]
    ST.write_json_atomic(OUT + ".json", rep)
    ST.write_text_atomic(OUT + ".md", "\n".join(md) + "\n")
    return rep


if __name__ == "__main__":
    r = main(sys.argv)
    print(json.dumps({"total": r["total"], "violations_log": r["violations_log"]}))
