"""TASK 36(d) — phân tích sau phản biện (đã xem dữ liệu). EV6: vì sao Suricata ở 5 req/s nhiều cảnh báo hơn ở 40 req/s.
Không chạy lại EV6, không đổi định nghĩa EV6.

Đầu vào (exports/ev/ev6_t36d/, chép từ nhánh results/azure-ev6-20261211 @82c965f + build Azure):
  r05_10_eve.json.zst   eve.json DUY NHẤT còn lại (lần 5 req/s số 10; build/t01-s1 trên Azure, các lần khác đã bị ghi đè)
  r05_10/r40_10 *_policy_log.jsonl, *_ev6_row.json, ev6.json (20 lần)
Cách làm:
  1. tách 188 cảnh báo (khử trùng 5-tuple+sid như telemetry.collect_ids_alerts) theo SID, ghi luật có threshold;
  2. kiểm hai tốc độ có cùng chuỗi action và cùng số SYN mỗi action (policy_log measure.syn) -> SID KHÔNG threshold
     (RANGE 1000002/1000003, ET DNS) phải bằng nhau ở hai tốc độ; phần chênh chỉ có thể đến từ SID có threshold;
  3. mô phỏng threshold Suricata (limit / both, track by_src, cửa sổ s giây) trên thời điểm SYN (flow event) ở
     nhịp 5 req/s thật và nhịp 40 req/s suy ra (thời điểm trong action co theo thời lượng action của r40_10).
    python scripts/t36d_ev6_threshold.py -> exports/ev/ev6_t36d/t36d.{md,json}
"""
import datetime
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from reconf.lib import storage as ST  # noqa: E402

D = os.path.join(ROOT, "exports", "ev", "ev6_t36d")
LABEL = "phân tích sau phản biện (đã xem dữ liệu) — TASK 36(d)"
ATT = "10.10.250.5"
# luật ET có threshold trong all.rules ghim (sha256 2c0823a8…, dòng 124555–124595); threshold.config của image rỗng
RULES = {2010937: ("limit", 5, 60, {3306}), 2010939: ("limit", 5, 60, {5432}), 2010935: ("limit", 5, 60, {1433}),
         2010936: ("limit", 5, 60, {1521}), 2002910: ("both", 5, 60, set(range(5800, 5821))),
         2001219: ("both", 5, 120, {22})}
N_IFACE = 3                       # --pcap=any: mỗi gói thấy trên 3 giao diện (raw/khử trùng = 3 ở SID 1000002)


def T(s):
    return datetime.datetime.fromisoformat(s.replace("+0000", "+00:00")).timestamp()


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def dur(x):
    t = x.get("timing") or {}
    return sum(t.get(k) or 0 for k in ("issue_s", "measure_s", "apply_s", "env_retry_s", "decide_s"))


def sim(pk, typ, c, s):
    out, ws, n, fired = set(), None, 0, False
    for t, fid in sorted(pk):
        if ws is None or t - ws >= s:
            ws, n, fired = t, 0, False
        n += 1
        if typ == "limit" and n <= c:
            out.add(fid)
        if typ == "both" and n >= c and not fired:
            out.add(fid)
            fired = True
    return len(out)


def main():
    p_eve = os.path.join(D, "r05_10_eve.json.zst")
    ev = [json.loads(x) for x in subprocess.run(["zstd", "-dc"], input=open(p_eve, "rb").read(), capture_output=True, check=True).stdout.splitlines()]
    row = json.load(open(os.path.join(D, "r05_10_ev6_row.json")))
    w0, w1 = row["attack_window"]
    L5 = [json.loads(x) for x in open(os.path.join(D, "r05_10_policy_log.jsonl"))]
    L40 = [json.loads(x) for x in open(os.path.join(D, "r40_10_policy_log.jsonl"))]
    ev6 = json.load(open(os.path.join(D, "ev6.json"), encoding="utf-8"))
    same_actions = [a["action"] for a in L5] == [b["action"] for b in L40]
    syn = lambda L: [(x.get("measure") or {}).get("syn") for x in L]  # noqa: E731
    same_syn = syn(L5) == syn(L40)
    # 1. cảnh báo theo SID (khử trùng như telemetry)
    seen, by, raw = set(), Counter(), Counter()
    sig = {}
    for e in ev:
        if e.get("event_type") != "alert" or e.get("src_ip") != ATT or not (w0 <= T(e["timestamp"]) <= w1):
            continue
        a = e["alert"]
        raw[a["signature_id"]] += 1
        sig[a["signature_id"]] = a["signature"]
        k = (e["src_ip"], e.get("src_port"), e["dest_ip"], e.get("dest_port"), e["proto"], a["signature_id"])
        if k not in seen:
            seen.add(k)
            by[a["signature_id"]] += 1
    obs_thr = sum(n for s, n in by.items() if s in RULES)
    obs_nothr = sum(n for s, n in by.items() if s not in RULES)
    # 3. mô phỏng
    d5, d40 = [dur(x) for x in L5], [dur(x) for x in L40]
    sc = (w1 - w0) / sum(d5)
    b5, b40 = [w0], [0.0]
    for x in d5:
        b5.append(b5[-1] + x * sc)
    for x in d40:
        b40.append(b40[-1] + x)

    def to40(t):
        for i in range(len(d5)):
            if b5[i] <= t < b5[i + 1] or i == len(d5) - 1:
                f = min(1, max(0, (t - b5[i]) / max(1e-9, b5[i + 1] - b5[i])))
                return b40[i] + f * d40[i], L5[i]["action"]
    flows = [e for e in ev if e.get("event_type") == "flow" and e.get("src_ip") == ATT and e.get("proto") == "TCP"
             and w0 <= T(e["flow"]["start"]) <= w1]
    per = {}
    for sid, (typ, c, s, ports) in RULES.items():
        fl = [e for e in flows if e["dest_port"] in ports]
        p5, p40 = [], []
        for e in fl:
            t = T(e["flow"]["start"])
            for j in range(min(3, max(1, e["flow"].get("pkts_toserver", 1)))):   # SYN + tối đa 2 truyền lại
                for _ in range(N_IFACE):
                    p5.append((t + j, e["flow_id"]))
                    p40.append((to40(t)[0] + j, e["flow_id"]))
        st = [T(e["flow"]["start"]) for e in fl]
        per[sid] = {"signature": sig.get(sid), "threshold": f"type {typ}, track by_src, count {c}, seconds {s}",
                    "flows": len(fl), "observed_5": by.get(sid, 0), "sim_5": sim(p5, typ, c, s), "sim_40": sim(p40, typ, c, s),
                    "span_5_s": round(max(st) - min(st), 1) if st else None,
                    "span_40_s": round(max(to40(x)[0] for x in st) - min(to40(x)[0] for x in st), 1) if st else None,
                    "actions": sorted({to40(x)[1] for x in st})}
    s5, s40 = sum(p["sim_5"] for p in per.values()), sum(p["sim_40"] for p in per.values())
    su = ev6.get("sensors", ev6).get("suricata") if isinstance(ev6.get("sensors", ev6), dict) else None
    res = {"label": LABEL, "inputs": {f: sha(os.path.join(D, f)) for f in sorted(os.listdir(D))
                                      if not f.startswith("t36d.")},
           "source_branch": "results/azure-ev6-20261211@82c965f",
           "eve_available": "chỉ lần 5 req/s số 10 (build/t01-s1 Azure, sha256 khớp bản trên VM); 19 lần khác bị ghi đè",
           "suricata": {"version": "7.0.7 (image ghim)", "threshold_config": "rỗng (chỉ dòng chú thích)",
                        "suppress": "không có", "capture": "--pcap=any (3 giao diện)", "flow_timeouts": "mặc định"},
           "same_action_sequence": same_actions, "same_syn_per_action": same_syn,
           "total_syn": sum(x or 0 for x in syn(L5)), "attack_s": {"5": round(w1 - w0, 1), "40": round(sum(d40), 1)},
           "alerts_r05_10": {"total": sum(by.values()), "by_sid": {str(s): {"n": n, "raw": raw[s], "sig": sig[s],
                                                                              "threshold": s in RULES}
                                                                    for s, n in by.most_common()},
                             "threshold_sids": obs_thr, "no_threshold_sids": obs_nothr},
           "ev6_counts": su,
           "simulation": {"per_sid": per, "sim_5": s5, "sim_40": s40, "observed_5": obs_thr,
                          "implied_40": (180 - obs_nothr), "observed_diff_median": 188 - 180, "sim_diff": s5 - s40}}
    res["verdict"] = (
        "Cơ chế khả dĩ (một phía, chưa kiểm chứng trên eve của lần 40 req/s): 6 luật ET SCAN có threshold theo nguồn với "
        "cửa sổ 60/120 s. Hai tốc độ có cùng chuỗi action và cùng số SYN mỗi action, nên các SID không threshold "
        f"({obs_nothr} cảnh báo ở lần 5 req/s) phải bằng nhau; chênh lệch chỉ đến từ SID có threshold. Ở 5 req/s các "
        "action quét cổng trải ~400–525 s (7–9 cửa sổ), ở 40 req/s chỉ ~52–72 s (1–2 cửa sổ) -> mỗi cửa sổ mới lại cho "
        f"thêm cảnh báo. Mô phỏng: {s5} (5 req/s; quan sát {obs_thr}) -> {s40} (40 req/s); suy từ số EV6: "
        f"{obs_thr} -> {180 - obs_nothr}. Hướng và độ lớn khớp (chênh mô phỏng {s5 - s40}, quan sát {188 - 180}). "
        "Tổng mô phỏng ở 5 req/s khớp quan sát nhưng TỪNG SID lệch (limit 3306/5432: 4 vs 5; SSH both/120 s: 3 vs 1) do "
        "giả định số SYN truyền lại, ba bản/giao diện và ranh giới cửa sổ -> mô phỏng chỉ ủng hộ hướng, không chứng minh. "
        "Kiểm chứng dứt điểm cần eve của một lần 40 req/s (không còn); không chạy lại EV6 theo TASK 36.")
    ST.write_json_atomic(os.path.join(D, "t36d.json"), res)
    ST.write_text_atomic(os.path.join(D, "t36d.md"), render(res))
    print(json.dumps({k: res[k] for k in ("same_action_sequence", "same_syn_per_action")}, ensure_ascii=False),
          res["simulation"]["sim_5"], res["simulation"]["sim_40"], obs_thr, obs_nothr)


def render(r):
    a, s = r["alerts_r05_10"], r["simulation"]
    md = ["# TASK 36(d) — EV6: Suricata ở 5 req/s nhiều cảnh báo hơn ở 40 req/s", "", f"> {r['label']}", "",
          f"- Nguồn: {r['source_branch']}; eve: {r['eve_available']}.",
          f"- Suricata {r['suricata']['version']}; threshold.config: {r['suricata']['threshold_config']}; suppress: "
          f"{r['suricata']['suppress']}; bắt gói {r['suricata']['capture']}; flow timeout {r['suricata']['flow_timeouts']}.",
          f"- Cùng chuỗi action ở hai tốc độ: {r['same_action_sequence']}; cùng số SYN mỗi action: "
          f"{r['same_syn_per_action']} (tổng {r['total_syn']}); thời gian tấn công 5 req/s {r['attack_s']['5']} s, "
          f"40 req/s {r['attack_s']['40']} s.", "",
          f"## Cảnh báo lần 5 req/s số 10 (tổng {a['total']} sau khử trùng 5-tuple+sid)", "",
          "| SID | chữ ký | sau khử trùng | thô | có threshold |", "|---|---|---|---|---|"]
    for sid, x in a["by_sid"].items():
        md.append(f"| {sid} | {x['sig']} | {x['n']} | {x['raw']} | {'có' if x['threshold'] else 'không'} |")
    md += ["", "## Mô phỏng threshold (nhịp 5 req/s thật vs nhịp 40 req/s suy ra)", "",
           "| SID | threshold | luồng | quan sát 5 | mô phỏng 5 | mô phỏng 40 | trải 5 (s) | trải 40 (s) |",
           "|---|---|---|---|---|---|---|---|"]
    for sid, x in s["per_sid"].items():
        md.append(f"| {sid} | {x['threshold']} | {x['flows']} | {x['observed_5']} | {x['sim_5']} | {x['sim_40']} | "
                  f"{x['span_5_s']} | {x['span_40_s']} |")
    md += ["", f"Tổng SID có threshold: quan sát {s['observed_5']}, mô phỏng {s['sim_5']} → {s['sim_40']}; suy từ EV6 "
           f"(180 − {a['no_threshold_sids']} cảnh báo không threshold): {s['implied_40']}.", "", "## Kết luận", "",
           r["verdict"], ""]
    return "\n".join(md)


if __name__ == "__main__":
    main()
