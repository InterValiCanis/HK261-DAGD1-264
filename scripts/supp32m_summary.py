"""supp32m (200 lượt _r3, --measure): so với pilot và KPI Chi phí theo độ đủ từng trường. OFFLINE. Bổ sung sau pilot.

KPI Chi phí (TASK 37a mục 5): % lượt có ĐỦ CPU, RAM, nhật ký CRS (audit/chặn), byte, lỗi. Đạt nếu >= 95 %; nêu lượt thiếu.
  CPU, RAM  = docker_stats.jsonl có mẫu của container công cụ (v2_attacker); lượt có lab nhưng không có mẫu nào = thiếu.
  CRS       = biến thể có WAF: có tệp waf_audit_*.log (tệp rỗng vẫn là đủ: không giao dịch nào bị ghi); biến thể không WAF: không áp dụng.
  byte      = Zeek conn.log của lượt, tính được byte gửi/nhận của máy tấn công.
  lỗi       = access log của proxy đọc được (đếm 403, 429, 4xx, 5xx).
So với pilot: chuỗi hành động, chi phí, số lần gọi, recall, tập fact (như scripts/t32d_compare.py).

    python scripts/supp32m_summary.py --runs <máy>=<gốc có exports/p7/runs> ... --raw <gốc có build/ đã giải nén> ..."""
import argparse
import glob
import json
import os
import statistics as S
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import p32b_summary as P32  # noqa: E402
import p7_pilot_summary as PS  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

FILL = ("greedy_static", "ucb", "linucb_cost_only", "random_fill", "eps_greedy", "best_fixed_dev_fill", "oracle_fixed", "dp_privileged")
EXPECT = {f"{v}/{p}_B{B}" for v in PS.VARIANTS for p in FILL for B in (2500, 5000, 10000)} | {f"{v}/passive_only" for v in PS.VARIANTS}
KEYS = ("order", "spent", "n_invocations", "recall_main", "recall_relaxed", "C_lib_actual", "stop", "cuts")
DROP = ("t", "ts", "time", "first_seen", "last_seen", "wall", "elapsed_s")


def strip(x):
    if isinstance(x, dict):
        return {k: strip(v) for k, v in x.items() if k not in DROP}
    return [strip(v) for v in x] if isinstance(x, list) else x


def jl(p):
    return [json.loads(x) for x in open(p, encoding="utf-8") if x.strip()]


def compare(new, old):
    a, b = (PS._j(os.path.join(d, "policy_result.json")) for d in (old, new))
    diff = [k for k in KEYS if a.get(k) != b.get(k)]
    fa, fb = (strip(PS._j(os.path.join(d, "attacker_facts.json"))) for d in (old, new))
    if fa != fb:
        diff.append("attacker_facts")
        if {(f["type"], str(f["value"])) for f in fa} != {(f["type"], str(f["value"])) for f in fb}:
            diff.append("tập fact")
    # từng bước: hành động, đích, quyết định, chi phí thật (trường `actual`)
    sa, sb = ([(r.get("action"), r.get("target"), r.get("decision"), r.get("actual")) for r in jl(os.path.join(d, "policy_log.jsonl"))] for d in (old, new))
    if sa != sb:
        diff.append("policy_log_seq")
    return diff


def q(xs, nd):
    xs = [x for x in xs if x is not None]
    return f"{S.median(xs):,.{nd}f}".replace(",", " ").replace(".", ",") if xs else "—"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", action="append", required=True)
    ap.add_argument("--raw", action="append", default=[])
    ap.add_argument("--pilot", action="append", default=["D:/wt_pkg_home", "D:/wt_pkg_azure"])
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p7", "supp32m_summary"))
    ap.add_argument("--recompare", action="store_true", help="giữ phần chấm trong JSON đã có, chỉ so lại với pilot")
    a = ap.parse_args(argv)
    gtc, waf = {}, {}
    prev = PS._j(a.out + ".json") if a.recompare else None
    if prev:
        waf = {v: v in prev["waf_variants"] for v in PS.VARIANTS}
    for v in [] if prev else PS.VARIANTS:
        t, s = v.split("-s")
        m = PS.gen.resolve(t, int(s))
        g3, _ = PS.D21.load_v3(a.v3, v)
        assert PS.gen.manifest_hash(m) == g3["manifest_sha256"], v
        gtc[v] = PS.D21.scorer_gt(g3, m)
    pilot = json.load(open(os.path.join(ROOT, "exports", "p7", "pilot_summary.json"), encoding="utf-8"))["per_run"]
    rows = {}
    for spec in a.runs:
        mach, root = spec.split("=", 1)
        for d in sorted(glob.glob(os.path.join(root, "exports", "p7", "runs", "*", "*_r3"))):
            v, name = os.path.basename(os.path.dirname(d)), os.path.basename(d)[:-3]
            k = f"{v}/{name}"
            assert k not in rows, k
            old = PS._find(a.pilot, os.path.join("exports", "p7", "runs", v, name))
            if prev:
                rows[k] = {**prev["runs"][k], "diff_pilot": compare(d, old) if old else ["không có lượt pilot"]}
                continue
            x = PS.score_run(d, v, gtc, a.raw, a.raw)
            x["measure"] = P32.measure(d)
            run = PS._j(os.path.join(d, "run.json"))
            # WAF: container ModSecurity có trong lab của biến thể
            waf[v] = waf.get(v, False) or any("waf" in str(c) for c in (run.get("containers") or {}))
            man = PS._j(os.path.join(d, "run_manifest.json"))
            rows[k] = {"machine": mach, "valid": x["valid"], "valid_parts": x["valid_parts"], "footprint_valid": man.get("footprint_valid"),
                       "macro": x["macro"], "micro": x["micro"], "spent": x["spent"], "n_invocations": x["n_invocations"], "wall_s": x["wall_s"],
                       "bytes": x["bytes"], "proxy": x["proxy"], "measure": x["measure"],
                       "suricata": (x["sensors"]["suricata"] or {}).get("by_group"), "suricata_total": (x["sensors"]["suricata"] or {}).get("total"),
                       "diff_pilot": compare(d, old) if old else ["không có lượt pilot"],
                       "pilot": {z: pilot[k][z] for z in ("macro", "micro", "spent", "n_invocations", "wall_s", "bytes")} if k in pilot else None}
            print(k, x["macro"], rows[k]["diff_pilot"], flush=True)
    for k, r in rows.items():
        m, has = r["measure"], waf[k.split("/")[0]]
        r["fields"] = {"cpu": m["attacker_cpu_mean_pct"] is not None, "ram": m["attacker_ram_max_mib"] is not None,
                       "crs": (m["crs_tx"] is not None) if has else None, "bytes": r["bytes"] is not None, "errors": r["proxy"] is not None}
        r["complete"] = all(x is not False for x in r["fields"].values())
    n, ok = len(EXPECT), sum(r["complete"] for k, r in rows.items() if k in EXPECT)
    miss = {k: [f for f, x in r["fields"].items() if x is False] for k, r in rows.items() if not r["complete"]}
    absent = sorted(EXPECT - set(rows))
    pct = int(1000 * ok / n) / 10
    same = [k for k, r in rows.items() if not r["diff_pilot"]]
    res = {"label": "bổ sung sau pilot", "n_expected": n, "n_runs": len(rows), "absent": absent, "kpi_cost": {"complete": ok, "pct": pct, "pass": pct >= 95, "missing": miss},
           "n_valid": sum(r["valid"] for r in rows.values()), "n_identical_to_pilot": len(same), "waf_variants": sorted(v for v in waf if waf[v]), "runs": rows}
    ST.write_json_atomic(a.out + ".json", res)
    p1 = lambda x: f"{x:.1f}".replace(".", ",")  # noqa: E731
    L = ["# supp32m: chạy lại 200 lượt pilot thiếu số đo chi phí (`_r3`, `--measure`)", "",
         "**Bổ sung sau pilot.** 8 chính sách lấp đầy × B = 2500/5000/10000 × 8 biến thể dev, cộng `passive_only` × 8. Mã `9f651de`, thư viện 6f995179 như pilot.", "",
         "## KPI Chi phí: độ đủ từng trường", "", f"**{ok}/{n} lượt = {p1(pct)} % đủ mọi trường → {'ĐẠT' if pct >= 95 else 'KHÔNG ĐẠT'}** (ngưỡng 95 %, cắt xuống một chữ số).", "",
         "| Trường | Có | Áp dụng | % |", "|---|---:|---:|---:|"]
    for f, nm in (("cpu", "CPU công cụ"), ("ram", "RAM công cụ"), ("crs", "Nhật ký CRS (biến thể có WAF)"), ("bytes", "Byte gửi/nhận (Zeek)"), ("errors", "Mã lỗi/chặn (log proxy)")):
        ap_ = [r["fields"][f] for r in rows.values() if r["fields"][f] is not None]
        L.append(f"| {nm} | {sum(ap_)} | {len(ap_)} | {p1(int(1000 * sum(ap_) / len(ap_)) / 10)} |")
    L += ["", "Lượt thiếu: " + (", ".join(f"{k} ({'/'.join(x)})" for k, x in sorted(miss.items())) if miss else "không có") + "."
          + (f" Lượt không có kết quả: {', '.join(absent)}." if absent else ""), "",
          "## So với pilot", "", f"Trùng tuyệt đối (chuỗi hành động, chi phí, số lần gọi, recall, fact): **{len(same)}/{len(rows)}**.", ""]
    dd = {k: r for k, r in rows.items() if r["diff_pilot"]}
    if dd:
        L += ["| Lượt | Máy | Khác ở | Macro pilot → lại | Chi phí pilot → lại |", "|---|---|---|---:|---:|"]
        for k, r in sorted(dd.items()):
            o = r["pilot"] or {}
            L.append(f"| {k} | {r['machine']} | {', '.join(r['diff_pilot'])} | {o.get('macro', 0):.4f} → {r['macro']:.4f} | {o.get('spent')} → {r['spent']} |".replace(".", ","))
        L += ["", "Nguồn lệch (xem từng bước trong `policy_log.jsonl`, xem dữ liệu rồi mới phân loại):", "",
              "- **t02-s2, 5 lượt:** chỉ khác id tự tăng của WordPress (`/wp-json/wp/v2/navigation/<id>/*`); nguồn số 4 đã khai.",
              "- **t03 (429 của Caddy), 9 lượt:** 34 bước tốn chi phí khác pilot, cả 34 có số quan sát bằng nhau, chỉ khác số lần gửi lại sau 429. "
              "Ở 3 lượt (greedy_static B10000, linucb_cost_only B5000 và B10000 ở t03-s2) ngân sách còn lại của pilot thiếu vài đơn vị so với trần của hành động kế (275, 272 so với 280; 3210 so với 3248) nên bị từ chối, còn lượt lại đủ (334, 280, 3249) nên được chạy; chuỗi hành động và fact khác theo từ đó.",
              "- **t01-s2 greedy_static B2500, 1 lượt:** trang `/ftp/quarantine` bị cắt của Juice Shop (nguồn số 2 đã khai) cho `crawl_deep` 24 thay vì 17 đơn vị, kéo theo phần sau."]
    L += ["", "## Số đo chi phí, trung vị trên 8 biến thể", "", "Cả ba máy cùng loại (Intel 8272CL, 4 vCPU), nên gộp thời gian, CPU, RAM được.", "",
          "| Chính sách | B | Thời gian (s) | CPU TB (%) | RAM đỉnh (MiB) | Gửi (MB) | Nhận (MB) | Suricata | CRS ghi / chặn | 403 | 429 | 5xx |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    g = defaultdict(list)
    for k, r in rows.items():
        g[k.split("/")[1]].append(r)
    order = [f"{p}_B{B}" for p in FILL for B in (2500, 5000, 10000)] + ["passive_only"]
    for nm in order:
        rs = g[nm]
        pol, _, B = nm.partition("_B")
        st = lambda c: q([(r["proxy"] or {"status": {}})["status"].get(c, 0) for r in rs], 0)  # noqa: E731,B023
        L.append(f"| {pol} | {B or '—'} | {q([r['wall_s'] for r in rs], 0)} | {q([r['measure']['attacker_cpu_mean_pct'] for r in rs], 1)} | {q([r['measure']['attacker_ram_max_mib'] for r in rs], 0)} | "
                 f"{q([r['bytes']['sent'] / 1e6 for r in rs if r['bytes']], 2)} | {q([r['bytes']['recv'] / 1e6 for r in rs if r['bytes']], 2)} | {q([r['suricata_total'] for r in rs], 0)} | "
                 f"{q([r['measure']['crs_tx'] for r in rs], 0)} / {q([r['measure']['crs_blocked'] for r in rs], 0)} | {st('403')} | {st('429')} | {st('5xx')} |")
    ST.write_text_atomic(a.out + ".md", "\n".join(L) + "\n")
    print(len(rows), "absent", absent, "KPI", ok, n, pct, "same", len(same), Counter(x for r in dd.values() for x in r["diff_pilot"]), "valid", res["n_valid"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
