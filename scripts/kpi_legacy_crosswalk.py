"""TASK 30g: LEGACY AUDIT (D01/T02) — bảng ánh xạ bước quy trình 2 LVTN -> action tương đương trong thư viện + kết quả
workflow_reproduced trong pilot (từ 30a nếu đã có). OFFLINE; KHÔNG tuyên bố đã tái lập đúng luận văn.

    python scripts/kpi_legacy_crosswalk.py --lib-root <worktree thư viện @ commit pilot> [--legacy <LEGACY_BASELINE_AUDIT.md>]
        [--pilot exports/p7/pilot_summary.json] -> exports/kpi/legacy_crosswalk.md

Nguồn: notes/baselines_spec.md #4 (khoá 11/12, trước dữ liệu vòng 1), research-docs/FINAL_PHASE1_COMPLETION.zip!
audit/LEGACY_BASELINE_AUDIT.md (đọc tài liệu, 12/12), reconf.lib.library.SPEC / policies.WORKFLOW_ORDER tại commit thư viện.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "exports", "kpi", "legacy_crosswalk.md")

# bước quy trình gốc (theo baselines_spec #4) -> action; sai lệch có chủ đích (spec #4 + ràng buộc ROE/lab chung)
STEPS = [
    ("Thu thập thụ động (subfinder / amass passive)", ["ct_log_query", "passive_dns"],
     "Nguồn thụ động là dịch vụ CT/passive-DNS GIẢ LẬP trong lab (không Internet); không wayback/gau."),
    ("Brute DNS chủ động (amass active / brute DNS)", ["dns_brute_large"],
     "Wordlist SecLists subdomains-top1million-5000 ghim commit, cắt 2000 dòng đầu (dns_large); tốc độ ≤ R = 40 req/s."),
    ("Dò virtual host qua Host header (ffuf, Minh Linh)", ["vhost_enum"],
     "Thực hiện bằng attack_worker (Python) thay ffuf; wordlist vhost ghim; cùng trần tốc độ."),
    ("Quét cổng top-1000 (naabu / nmap)", ["ports_top1000"],
     "attack_worker quét TCP connect (1 lần, không retry) danh sách nmap-ports-top1000 (SecLists ghim) thay quét SYN "
     "của naabu/nmap; không nhận diện OS/phiên bản dịch vụ kiểu nmap -O/-sV."),
    ("Thăm dò HTTP (httpx)", ["http_probe"], "attack_worker; đọc thân tới BODY_CAP 256 KB (quy tắc 9)."),
    ("Nhận diện công nghệ (Aquatone / Wappalyzergo)", ["tech_fingerprint"],
     "Nhận diện từ header/thân theo chữ ký của thư viện; không chụp màn hình (Aquatone)."),
    ("Crawl (hakrawler / gospider)", ["crawl_deep"], "Crawler của attack_worker, độ sâu 3, ≤ 100 trang; không "
     "nguồn lịch sử bên ngoài."),
    ("Dò nội dung (ffuf / dirsearch)", ["cd_generic"], "attack_worker với Web-Content/common.txt (SecLists ghim) "
     "thay wordlist mặc định của ffuf/dirsearch."),
    ("Quét Nuclei", ["nuclei_tech", "nuclei_exposure_info"],
     "Nuclei v3.11.1, templates v10.5.4 ghim; CHỈ allowlist mức info (tag tech|exposure, hash ghim), luôn -ni; "
     "bản gốc chạy toàn bộ template — sai lệch lớn nhất, bắt buộc theo ROE (quy tắc 2)."),
]
COMMON = ["Mọi action đi qua Gateway (scope ROE, ngân sách cứng, kill switch), ghi audit chuỗi băm.",
          "Trần tốc độ R = 40 request trong mọi cửa sổ 1 s (đo bằng dấu thời gian kernel); AIMD theo origin khi gặp 429.",
          "Lab cô lập (Docker --internal, không default route, DNS không forward): bỏ mọi bước cần Internet.",
          "Thứ tự cố định theo pipeline gốc, không phản ứng quan sát (chính sách tiền tố): chạy 1 lần ở B_max rồi cắt "
          "theo lưới B."]


def sha_lf(p):
    return hashlib.sha256(open(p, "rb").read().replace(b"\r\n", b"\n")).hexdigest()


def lib_info(lib_root):
    sys.path[:0] = [os.path.join(lib_root, "src"), os.path.join(lib_root, "range", "gen")]
    from reconf.lib import library as L, policies as P
    spec = {row[1]: row for row in L.SPEC}
    commit = subprocess.run(["git", "-C", lib_root, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    wl = json.load(open(os.path.join(lib_root, "exports", "p4", "wordlists.json"), encoding="utf-8"))
    return {"order": list(P.WORKFLOW_ORDER), "spec": spec, "group": dict(L.GROUP), "commit": commit,
            "crawl": dict(L.CRAWL), "wl": {k: v["n"] for k, v in wl["lists"].items()}, "seclists": wl["commit"]}


def pilot_rows(path):
    if not path or not os.path.exists(path):
        return None
    p = json.load(open(path, encoding="utf-8"))
    out = {}
    for v, x in (p.get("variants") or {}).items():
        w = x.get("workflow_reproduced") or {}
        out[v] = {B: (w.get(B) or {}) for B in ("1000", "2500", "5000", "10000")}
    return out


def _f(x):
    return "NA" if x is None else f"{x:.4f}".replace(".", ",")


def render(info, legacy_sha, pilot):
    L = ["# Đối chiếu quy trình 2 LVTN → thư viện action (TASK 30g, D01/T02)", "",
         "**Phạm vi tuyên bố.** Đây là ánh xạ *chức năng* từ các bước quy trình mô tả trong hai luận văn tiền nhiệm "
         "(Phạm Thành Công 2021; Nguyễn Minh Linh 2024) sang action tương đương trong thư viện của đề tài, dùng làm baseline "
         "`workflow_reproduced` (#4, notes/baselines_spec.md, khoá 11/12). **Không** tuyên bố đã tái lập đúng hệ thống, "
         "phiên bản công cụ hay kết quả của luận văn: nguồn chỉ là việc đọc tài liệu (bìa, tóm tắt, mục lục, chương đánh "
         "giá/kết luận), không chạy mã gốc, không có log gốc; trạng thái tái lập của cả hai: UNVERIFIED.", "",
         f"Nguồn: research-docs/FINAL_PHASE1_COMPLETION.zip!audit/LEGACY_BASELINE_AUDIT.md (sha256 LF `{legacy_sha}`); "
         f"notes/baselines_spec.md #4; thư viện tại commit round2-prep `{info['commit']}` "
         f"(policies.WORKFLOW_ORDER, library.SPEC); wordlist SecLists @ `{info['seclists']}`.", "",
         "## Bảng ánh xạ", "",
         "| # | bước quy trình gốc (công cụ gốc) | action trong thư viện (số, nhóm) | phiên bản/cấu hình dùng trong lab | "
         "sai lệch có chủ đích |", "|---|---|---|---|---|"]
    for k, (step, acts, dev) in enumerate(STEPS, 1):
        a_txt = "; ".join(f"`{a}` (#{info['spec'][a][0]}, {info['group'].get(a)})" for a in acts)
        cfg = []
        for a in acts:
            g = info["group"].get(a)
            if a == "dns_brute_large":
                cfg.append(f"dns_large {info['wl'].get('dns_large')} dòng")
            elif a == "vhost_enum":
                cfg.append(f"vhost {info['wl'].get('vhost')} dòng")
            elif a == "ports_top1000":
                cfg.append(f"ports_top1000 {info['wl'].get('ports_top1000')} cổng")
            elif a == "cd_generic":
                cfg.append(f"cd_generic {info['wl'].get('cd_generic')} dòng")
            elif a == "crawl_deep":
                d, n = info["crawl"]["crawl_deep"]
                cfg.append(f"độ sâu {d}, ≤ {n} trang")
            elif g == "nuclei":
                cfg.append("Nuclei v3.11.1 / templates v10.5.4, allowlist info")
            elif g == "passive":
                cfg.append("nguồn thụ động giả lập trong lab")
            else:
                cfg.append("attack_worker (image python 3.12.16 ghim)")
        L.append(f"| {k} | {step} | {a_txt} | {'; '.join(dict.fromkeys(cfg))} | {dev} |")
    L += ["", "Thứ tự thực thi (policies.WORKFLOW_ORDER): " + " → ".join(f"`{a}`" for a in info["order"]) + ".", "",
          "Sai lệch chung cho mọi bước:", ""] + [f"- {x}" for x in COMMON]
    L += ["", "## Bằng chứng đánh giá trong luận văn gốc (theo hồ sơ đọc, không xác minh lại)", "",
          "- Công (2021): Ch. 6, PDF 62–66 — kiểm thử đơn vị/tích hợp, so đầu ra công cụ; Bảng 6.2 sáu mục Pass. Không "
          "thấy GT độc lập, PRF chuẩn hoá, CI trong các đoạn đã đọc.",
          "- Linh (2024): Ch. 5, PDF 115–126 — kiểm thử đơn vị/tích hợp, đối chiếu đầu ra và thời gian; Bảng 5.14 đối sánh "
          "tính năng. Chưa xác lập matched conditions, PRF, CI.",
          "- Hệ quả: số liệu gốc không so trực tiếp với recall theo GT của đề tài; workflow_reproduced chỉ là đại diện "
          "chức năng của quy trình dưới cùng Gateway, ngân sách và GT.", "",
          "## Kết quả workflow_reproduced trong pilot P7 (GT v3, từ 30a)", ""]
    if not pilot:
        L.append("_Chờ 30a (chấm pilot sau khi đủ job). Chạy lại script với --pilot exports/p7/pilot_summary.json._")
    else:
        L += ["| biến thể | B=1000 | B=2500 | B=5000 | B=10000 |", "|---|---|---|---|---|"]
        for v, r in pilot.items():
            L.append(f"| {v} | " + " | ".join(_f(r[B].get("macro")) for B in ("1000", "2500", "5000", "10000")) + " |")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib-root", required=True)
    ap.add_argument("--legacy", required=True)
    ap.add_argument("--pilot", default=os.path.join(ROOT, "exports", "p7", "pilot_summary.json"))
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    info = lib_info(a.lib_root)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    txt = render(info, sha_lf(a.legacy), pilot_rows(a.pilot))
    with open(a.out + ".tmp", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(txt)
    os.replace(a.out + ".tmp", a.out)
    print("ok", a.out)


if __name__ == "__main__":
    main()
