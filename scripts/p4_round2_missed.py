"""TASK 29 (OFFLINE, CHỈ GIẢI THÍCH — không sửa thư viện): mỗi mục "dự báo thu thêm nhưng chưa thu" của vòng 2
(exports/p4/round2/summary.json vs_bound.predicted_gain_missed) -> 4 câu hỏi:
 (1) PHÁT RA: file kho nào (tài nguyên trích từ image ghim, như cận trên) phát ra đường dẫn; attacker vòng 2 có TẢI file
     đó không (log proxy/Zeek của run). Không tải -> file không được tham chiếu/không tới được (giả định A1 lạc quan);
 (2) GỬI: attacker vòng 2 có gửi request khớp route không (log proxy/Zeek, cùng host+cổng);
 (3) PHẢN HỒI: trạng thái nhận được; 2xx mà không có fact -> bộ phân loại (soft-404/tiền tố) hoặc định nghĩa tồn tại;
 (4) PHÂN LOẠI CUỐI.
Mục không phải endpoint: phân loại theo nhóm dự báo (ip_sweep / DAG / header / chứng chỉ / tên gốc / api_docs).

    python scripts/p4_round2_missed.py --builds <v>=<build_dir> ... --assets <kho> --r2 D:/wt_r2fix
        -> exports/p4/round2/missed_vs_bound.{md,json}
"""
import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts"), os.path.join(ROOT, "range", "gen")]
from reconf.lib import storage as ST  # noqa: E402
from v2.gt import routes as R  # noqa: E402
import gt_v3_signal_audit as SA  # noqa: E402
import gt_v3_r2_bound as RB  # noqa: E402

OUT = os.path.join(ROOT, "exports", "p4", "round2", "missed_vs_bound")
# kho -> tien to URL noi app phuc vu file (de doi chieu file kho voi request attacker)
SERVE_PREFIX = {"juice": "/", "prom": "/assets/", "tr": "/dashboard/", "tr_html": "/dashboard/",
                "grafana_build": "/public/build/", "wp_includes": "/wp-includes/", "ghost_frontend": "/"}


def emit_index(aw, assets):
    """app -> {duong dan chuan hoa: [(kho, file tuong doi)]} (js_extract tung file, nhu can tren)."""
    idx = {}
    for app, dirs in RB.CORPUS.items():
        m = defaultdict(list)
        for d in dirs:
            base = os.path.join(assets, d)
            for dp, _, fs in os.walk(base):
                for f in fs:
                    if not f.endswith(RB.TEXT_EXT):
                        continue
                    rel = os.path.relpath(os.path.join(dp, f), base).replace(os.sep, "/")
                    ex = aw.js_extract(open(os.path.join(dp, f), encoding="utf-8", errors="replace").read(), "/" + rel)
                    for p in ex["paths"]:
                        m[R.normalize_route(p)].append((d, rel))
                    for b, t in ex["params"]:
                        m[R.normalize_route(b + "/1" + t)].append((d, rel))
        idx[app] = m
    return idx


def diagnose(v, x, build, idx, gt):
    m = json.load(open(os.path.join(build, "resolved_manifest.json"), encoding="utf-8"))
    reqs = SA.http_requests(build, m["slot"]["roles"]["attacker"])
    by_hp = defaultdict(list)
    fetched = set()
    for h, port, pth, st, _ in reqs:
        by_hp[h].append((port, pth, st))
        if st and 200 <= st < 300:
            fetched.add(urlsplit(pth).path)
    facts = {f["value"]: f for f in gt["facts"]}
    ipof = {f["value"]: (f.get("attributes") or {}).get("a") for f in gt["facts"] if f["type"] == "domain_dns"}
    rows = []
    for item in x["vs_bound"]["predicted_gain_missed"]:
        t, val = item.split("|", 1)
        f = facts.get(val) or {}
        a = f.get("attributes") or {}
        row = {"variant": v, "type": t, "value": val, "app": a.get("app"), "route": a.get("route")}
        if t != "endpoint":
            row.update(group="non_endpoint", cause={"ip": "ip_sweep_or_dns", "service": "ip_sweep_or_probe",
                                                    "technology": "tech_signal", "exposure": "exposure_rule_or_endpoint",
                                                    "domain_dns": "dns"}.get(t, t))
            rows.append(row)
            continue
        u = urlsplit(val)
        host, port = (u.hostname or "").lower(), u.port or (443 if u.scheme == "https" else 80)
        rx = R.pattern_regex(a.get("route") or R.normalize_route(u.path))
        srcs = (idx.get(a.get("app")) or {})
        emitters = sorted({fe for p, fl in srcs.items() if rx.match(p) for fe in fl})[:10]
        loaded = [e for e in emitters if (SERVE_PREFIX.get(e[0], "/") + e[1]) in fetched]
        sts = [st for hh in {host, ipof.get(host) or ""} for (p, pth, st) in by_hp.get(hh, ())
               if p in (port, None) and rx.match(R.normalize_route(pth))]
        c = Counter(sts)
        row.update(emitters=[f"{d}/{r}" for d, r in emitters], emitter_loaded=[f"{d}/{r}" for d, r in loaded],
                   sent=bool(sts), statuses=dict(sorted(((str(k), n) for k, n in c.items()))))
        relaxed = {400, 422, 500, 501}
        if emitters and all(e[0] == "ghost_frontend" and not e[1].startswith("public/") for e in emitters):
            row["group"], row["cause"] = "forecast_error", ("kho ghost_frontend cua can tren gom file PHIA MAY CHU (khong cong "
                                                             "khai) -> du bao thoi phong")
        elif not emitters and not sts and a.get("app") == "grafana":
            row["group"], row["cause"] = "design_limit", ("du bao tu spec public/openapi3.json; spec chi duoc tham chieu "
                                                           "trong chunk swagger*.js (tai luoi) -> attacker khong tai -> khong biet spec")
        elif sts and set(c) <= relaxed and not any(s_ and 200 <= s_ < 300 for s_ in c):
            row["group"], row["cause"] = "existence_definition", ("phat ra + gui, nhan 400/422/500/501: GT v3 ton tai theo nguon "
                                                                   "(moi trang thai), Q1 xep relaxed (khong vao recall chinh)")
        elif sts and set(c) <= {301, 302, 303, 307, 308}:
            row["group"], row["cause"] = "existence_definition", "gui, nhan 3xx: GT v3 ton tai theo nguon, Q1 xep redirect"
        elif sts and 499 in c:
            row["group"], row["cause"] = "existence_definition", "gui, luong SSE/giu ket noi -> 499 (attacker ngat theo han doc)"
        elif not emitters:
            row["group"], row["cause"] = "not_emitted_offline", "du bao tu nguon khac (spec/REST) - xem nhom"
        elif not sts and not loaded:
            row["group"], row["cause"] = "design_limit", "file JS phat ra KHONG duoc tai o vong 2 (khong duoc tham chieu / chunk dong) - gia dinh A1 lac quan"
        elif not sts:
            row["group"], row["cause"] = "bug_or_budget", "file da tai, duong dan phat ra nhung KHONG gui (kiem ngan sach / hang doi extracted_verify)"
        elif any(s and 200 <= s < 300 for s in c):
            row["group"], row["cause"] = "existence_definition", "nhan 2xx nhung khong ghi fact (bo phan loai soft-404/tien to vs GT v3)"
        elif c.get(429):
            row["group"], row["cause"] = "rate_limited", "chi nhan 429"
        else:
            row["group"], row["cause"] = "existence_definition", "gui nhung nhan 3xx/4xx/5xx (GT v3 tinh ton tai, attacker khong)"
        rows.append(row)
    return rows


def render(res):
    L = ["# TASK 29 — mục dự báo (RESULT 26) chưa thu ở vòng 2: chẩn đoán OFFLINE (không sửa thư viện)", "",
         "Nguồn: summary.json vs_bound; log proxy/Zeek của run vòng 2; kho tài nguyên trích từ image ghim + bộ trích JS vòng 2 "
         "(sha đoạn trích không đổi f541145→3afbe59). Phân loại: design_limit (giới hạn thiết kế / giả định lạc quan), "
         "existence_definition (khác định nghĩa tồn tại GT v3 vs công cụ), bug_or_budget (nghi lỗi cài đặt / ngân sách), "
         "rate_limited, non_endpoint, not_emitted_offline.", "",
         "| biến thể | nhóm | số |", "|---|---|---|"]
    c = Counter((r["variant"], r["group"]) for r in res["rows"])
    L += [f"| {v} | {g} | {n} |" for (v, g), n in sorted(c.items())]
    c2 = Counter((r["group"], r["cause"]) for r in res["rows"])
    L += ["", "## Nhóm × nguyên nhân (gộp)", "", "| nhóm | nguyên nhân | số |", "|---|---|---|"]
    L += [f"| {g} | {cz} | {n} |" for (g, cz), n in c2.most_common()]
    L += ["", "## Chi tiết endpoint", "", "| biến thể | route | nhóm | file phát ra (≤3) | đã tải | gửi | trạng thái |",
          "|---|---|---|---|---|---|---|"]
    for r in res["rows"]:
        if r["type"] == "endpoint":
            L.append(f"| {r['variant']} | {r.get('route')} | {r['group']} | {', '.join(r.get('emitters', [])[:3])} | "
                     f"{len(r.get('emitter_loaded', []))} | {'có' if r.get('sent') else 'không'} | {r.get('statuses')} |")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--builds", nargs="+", required=True)
    ap.add_argument("--assets", required=True)
    ap.add_argument("--r2", default="D:/wt_r2fix")
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    a = ap.parse_args(argv)
    aw, _ = RB.load_r2(a.r2)
    idx = emit_index(aw, a.assets)
    summ = json.load(open(os.path.join(ROOT, "exports", "p4", "round2", "summary.json"), encoding="utf-8"))
    rows = []
    for spec in a.builds:
        v, b = spec.split("=", 1)
        x = summ["variants"].get(v) or {}
        if x.get("missing"):
            continue
        gt = json.load(open(os.path.join(a.v3, v, "run1", "gt_v3_final.json"), encoding="utf-8"))
        rr = diagnose(v, x, b, idx, gt)
        rows += rr
        print(v, Counter(r["group"] for r in rr).most_common(), flush=True)
    res = {"rows": rows}
    ST.write_json_atomic(OUT + ".json", res)
    ST.write_text_atomic(OUT + ".md", render(res))


if __name__ == "__main__":
    main()
