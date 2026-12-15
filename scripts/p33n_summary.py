"""33b-native — tổng hợp 16 lượt Auto-Recon chạy nguyên bản (notes/spec_33b_c_d.md, mục 33b-native). OFFLINE.
Nhãn: "33b-native, đối chứng lịch sử, không cùng ngân sách". Chấm GT v3 + đếm cảnh báo/Zeek/byte: BỘ CHẤM CHUNG với pilot
(p7_pilot_summary.score_run). Fact do scripts/ar_map.py (supp32-prep) ghi trước vào từng thư mục lượt.
Request trên dây = gói DNS + SYN + HTTP không mã hoá (bộ bắt gói) + HTTP trong TLS (log proxy của đích, client = máy tấn công)
+ request tới nguồn thụ động giả qua TLS (log passive_plus); KHÔNG gồm request cổng từ chối.

    python scripts/p33n_summary.py --src <gốc có exports/ và build/>      -> exports/p7/legacy_native.{md,json}"""
import argparse
import glob
import json
import os
import statistics as S
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import p32b_summary as P32  # noqa: E402
import p7_pilot_summary as PS  # noqa: E402
from reconf.lib import runner as RN, storage as ST  # noqa: E402

LABEL = "33b-native, đối chứng lịch sử, không cùng ngân sách"
PRESETS = ("basic", "moderate")


def is_tls(line):
    """Dòng log proxy (Traefik | nginx | Caddy) của một request vào qua TLS?"""
    q = json.loads(line)
    return (q.get("RequestScheme") or q.get("scheme")) == "https" or bool((q.get("request") or {}).get("tls"))


def stats_usage(path):
    """docker_stats.jsonl -> CPU trung bình/đỉnh (%), RAM đỉnh (MiB), tách công cụ | cổng | lab (tổng theo thời điểm)."""
    at = defaultdict(lambda: defaultdict(lambda: [0.0, 0.0]))
    for ln in open(path, encoding="utf-8"):
        r = json.loads(ln)
        n = r["name"]
        g = "tool" if n == "v2_attacker_ar" else "gate" if n == "v2_attacker" else "lab"
        c = at[g][r["t"]]
        c[0] += float(str(r.get("cpu") or 0).rstrip("%") or 0)
        c[1] += P32._mib(str(r.get("mem", "")).split("/")[0]) or 0.0
    return {g: {"cpu_mean_pct": round(S.fmean(x[0] for x in v.values()), 1), "cpu_max_pct": round(max(x[0] for x in v.values()), 1),
                "ram_max_mib": round(max(x[1] for x in v.values()), 1), "samples": len(v)} for g, v in at.items()}


def one(d, v, gtc, src):
    run, man, pr = (json.load(open(os.path.join(d, f), encoding="utf-8")) for f in ("run.json", "run_manifest.json", "policy_result.json"))
    b = os.path.join(src, run["build_dir"])
    x = PS.score_run(d, v, gtc, [src], [src])
    with_nmap = PS.SC.recall(gtc[v][0], {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in
                             json.load(open(os.path.join(d, "attacker_facts_nmap.json"), encoding="utf-8"))}, neutral=gtc[v][1])[0]
    tls = sum(is_tls(ln) for ln in PS._zlines(os.path.join(b, "logs", "proxy", "access.log.zst")) if RN._client_of(ln) == RN.ATTACKER_IP)
    pp = [json.loads(ln) for ln in open(os.path.join(b, "logs", "passive_plus", "access.jsonl"), encoding="utf-8")]
    c = man["sniffer"]["counts"]
    crs = P32.measure(d)
    zc = PS._zeek(os.path.join(b, "zeek", "logs", "conn.log.zst")) or []
    http = PS._zeek(os.path.join(b, "zeek", "logs", "http.log.zst")) or []
    return {"variant": v, "preset": pr["preset"], "valid": bool(pr["native_ok"]) and run.get("status") == "ok" and not run.get("restarts") and not run.get("oom_killed"),
            "hard_cap": bool(pr.get("hard_cap_hit")), "tool_wall_s": pr["wall_s"],
            "wire": {"dns": c.get("D", 0), "syn": c.get("S", 0), "http_plain": c.get("H", 0), "http_tls": tls, "passive_log": len(pp),
                     "total": c.get("D", 0) + c.get("S", 0) + c.get("H", 0) + tls},
            "gate_denied": pr["checks"]["i_no_egress"]["gate_denied"], "gate_http": pr["gate_summary"]["l7"]["requests"],
            "outside_lab": pr["checks"]["i_no_egress"]["outside_lab"], "net_max_1s": man["rate_net"]["max_1s_sliding"],
            "proxy": x["proxy"], "bytes": x["bytes"], "macro": x["macro"], "micro": x["micro"], "macro_with_nmap_tech": with_nmap["macro"],
            "per_type": x["per_type"], "suricata": x["sensors"]["suricata"], "zeek": x["sensors"]["zeek"],
            "zeek_rows": {"conn": sum(r.get("id.orig_h") == RN.ATTACKER_IP for r in zc), "http": sum(r.get("id.orig_h") == RN.ATTACKER_IP for r in http)},
            "crs_tx": crs["crs_tx"], "crs_blocked": crs["crs_blocked"], "usage": stats_usage(os.path.join(d, "docker_stats.jsonl")),
            "facts": len(json.load(open(os.path.join(d, "attacker_facts.json"), encoding="utf-8"))),
            "commit": man["commit"], "images": pr["images"]}


def iq(xs, f="{:.0f}"):
    xs = [x for x in xs if x is not None]
    if not xs:
        return "—"
    q = S.quantiles(xs, n=4, method="inclusive") if len(xs) > 1 else [xs[0]] * 3
    s = f"{f} [{f}; {f}]".format(S.median(xs), q[0], q[2])
    return s.replace(".", ",")


def render(rows, note=None):
    P = {p: [r for r in rows if r["preset"] == p] for p in PRESETS}
    L = [f"# Auto-Recon chạy nguyên bản ({LABEL})", "",
         "**Không so trực tiếp với các chính sách có ngân sách B.** Không cắt ngân sách, không ép nhịp, trần 60 phút. Đã quyết định SAU khi xem kết quả "
         "33b thử 3 (quyết định hậu kiểm số 7, chờ GVHD xác nhận). Máy azure4 khác cấu hình các máy đo: thời gian, CPU, RAM chỉ để tham khảo. "
         "Mọi request web đi qua proxy ghi nhật ký của cổng, nên nhịp đo được không phải tốc độ gốc của công cụ. Nuclei chỉ chạy template trong allowlist ghim hash (mức info).", "",
         *([f"**CẢNH BÁO: {note}**", ""] if note else []),
         "Mỗi ô: trung vị [tứ phân vị 1; 3] trên 8 biến thể dev.", "", "| Số đo | basic | moderate |", "|---|---:|---:|"]
    add = lambda n, f, fmt="{:.0f}": L.append(f"| {n} | " + " | ".join(iq([f(r) for r in P[p]], fmt) for p in PRESETS) + " |")
    L.append("| Lượt hợp lệ / hết giờ | " + " | ".join(f"{sum(r['valid'] for r in P[p])}/{len(P[p])} / {sum(r['hard_cap'] for r in P[p])}" for p in PRESETS) + " |")
    add("Thời gian công cụ (s)", lambda r: r["tool_wall_s"])
    add("Request trên dây (tổng)", lambda r: r["wire"]["total"])
    add("— gói DNS", lambda r: r["wire"]["dns"])
    add("— SYN", lambda r: r["wire"]["syn"])
    add("— HTTP không mã hoá", lambda r: r["wire"]["http_plain"])
    add("— HTTP trong TLS (log proxy đích)", lambda r: r["wire"]["http_tls"])
    add("Request bị cổng từ chối (không tính ở trên)", lambda r: r["gate_denied"])
    add("Đỉnh đơn vị trong 1 s", lambda r: r["net_max_1s"])
    add("Byte gửi (MB, Zeek)", lambda r: r["bytes"]["sent"] / 1e6, "{:.1f}")
    add("Byte nhận (MB, Zeek)", lambda r: r["bytes"]["recv"] / 1e6, "{:.1f}")
    add("Phản hồi 429 (log proxy)", lambda r: r["proxy"]["status"].get("429", 0))
    add("Cảnh báo Suricata, luật của range", lambda r: r["suricata"]["by_group"].get("range", 0))
    add("Cảnh báo Suricata, ET/GPL", lambda r: r["suricata"]["by_group"].get("etgpl", 0))
    add("Zeek notice", lambda r: r["zeek"]["total"])
    add("CRS: giao dịch ghi log (biến thể có WAF)", lambda r: r["crs_tx"])
    add("CRS: bị chặn (biến thể có WAF)", lambda r: r["crs_blocked"])
    add("CPU công cụ, trung bình (%)", lambda r: (r["usage"].get("tool") or {}).get("cpu_mean_pct"))
    add("RAM công cụ, đỉnh (MiB)", lambda r: (r["usage"].get("tool") or {}).get("ram_max_mib"))
    add("CPU cổng, trung bình (%)", lambda r: (r["usage"].get("gate") or {}).get("cpu_mean_pct"))
    add("Recall macro (GT v3)", lambda r: r["macro"], "{:.3f}")
    add("Recall macro, thêm tên sản phẩm nmap (độ nhạy)", lambda r: r["macro_with_nmap_tech"], "{:.3f}")
    add("Recall micro (GT v3)", lambda r: r["micro"], "{:.3f}")
    L += ["", "## Recall và precision theo loại fact", "",
          "P và F1 khớp một-một (mục 12 của `pilot_summary.md`). Dấu —: không lượt nào có giá trị; (n=…): số lượt có giá trị khi thiếu.", "",
          "| Loại | R basic | P basic | R moderate | P moderate |", "|---|---:|---:|---:|---:|"]
    for t in PS.TYPES:
        cs = []
        for p in PRESETS:
            for k in ("recall", "precision_11"):
                xs = [r["per_type"][t].get(k) for r in P[p]]
                n = sum(x is not None for x in xs)
                cs.append(iq(xs, "{:.2f}") + (f" (n={n})" if 0 < n < len(xs) else ""))
        L.append(f"| {t} | " + " | ".join(cs) + " |")
    L += ["", "## Từng lượt", "", "| Biến thể | Preset | Hợp lệ | Giây | Trên dây | Suricata range | ET/GPL | CRS chặn | Macro | Micro | Fact |",
          "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in rows:
        g = r["suricata"]["by_group"]
        L.append(f"| {r['variant']} | {r['preset']} | {'có' if r['valid'] else 'KHÔNG'} | {r['tool_wall_s']:.0f} | {r['wire']['total']} | {g.get('range', 0)} | "
                 f"{g.get('etgpl', 0)} | {'—' if r['crs_blocked'] is None else r['crs_blocked']} | " + f"{r['macro']:.3f} | {r['micro']:.3f}".replace(".", ",") + f" | {r['facts']} |")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p7", "legacy_native"))
    ap.add_argument("--note", help="cảnh báo in ở đầu bảng và ghi vào JSON")
    a = ap.parse_args(argv)
    rows = []
    for v in PS.VARIANTS:
        tid, seed = v.split("-s")
        m = PS.gen.resolve(tid, int(seed))
        gt3, _ = PS.D21.load_v3(a.v3, v)
        assert PS.gen.manifest_hash(m) == gt3["manifest_sha256"], v
        gtc = {v: PS.D21.scorer_gt(gt3, m)}
        for p in PRESETS:
            d = os.path.join(a.src, "exports", "p7", "legacy", v, f"autorecon_{p}_native")
            assert json.load(open(os.path.join(d, "run.json"), encoding="utf-8"))["manifest_sha256"] == gt3["manifest_sha256"], d
            rows.append(one(d, v, gtc, a.src))
            print(v, p, flush=True)
    ST.write_json_atomic(a.out + ".json", {"label": LABEL, "note": a.note, "runs": rows})
    ST.write_text_atomic(a.out + ".md", render(rows, a.note))
    return 0


if __name__ == "__main__":
    sys.exit(main())
