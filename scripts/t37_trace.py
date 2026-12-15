"""TASK 37a muc 3a: bang truy vet du lieu tho -> ket qua. Bo sung sau pilot.

Mot luot TRUY VET DUOC khi MOI file log tho ghi trong run_manifest.json (proxy, Zeek, Suricata) con it nhat mot ban co
dung sha256, trong: kho luu tru (exports/archive_manifest_*.json, C:/lab-cache/archive/*.sha256), nhanh results/*, hoac
thu muc nguon tren dia. Luot khong co run_manifest / khong khai log nao = KHONG truy vet duoc. Khong lam tron len.
Su kien sniffer (attack/bridge_events.log) bi xoa theo chinh sach sau khi ghi sha256 + so dem -> bao rieng, khong tinh.

python scripts/t37_trace.py [--out exports/kpi/trace_t37]"""
import argparse
import glob
import hashlib
import json
import os
import re
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE = ("access.log", "eve.json", "conn.log", "dns.log", "http.log")     # log du de tinh lai request/canh bao
RAW = ("logs/", "zeek/logs/", "suricata/logs/")
ARCH = "C:/lab-cache/archive"
P7 = r"exports/p7/runs/(?P<v>[^/]+)/(?P<r>[^/]+)/run_manifest\.json$"
P4 = r"exports/p4/(?P<v>t\d\d-s\d)/run_manifest\.json$"


def git(*a):
    return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, check=True).stdout


def sha(b):
    return hashlib.sha256(b).hexdigest()


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def raw_files(man):
    return {k: v["sha256"] for k, v in (man.get("files") or {}).items() if k.startswith(RAW)}


def status(man, have):
    """-> (truy vet duoc?, so log khai, [log thieu])."""
    if not man:
        return False, 0, ["run_manifest.json"]
    raw = raw_files(man)
    miss = sorted(k for k, h in raw.items() if h not in have)
    return bool(raw) and not miss, len(raw), miss or ([] if raw else ["(manifest khong khai log tho)"])


def archive_hashes(root=ROOT, arch=ARCH):
    have = {}
    for f in sorted(glob.glob(os.path.join(root, "exports", "archive_manifest_*.json"))):
        d = json.load(open(f, encoding="utf-8"))
        for files in d["dirs"].values():
            for v in files.values():
                have.setdefault(v[0], d["archive"]["file"])
    for f in sorted(glob.glob(os.path.join(arch, "*.sha256"))):
        for line in open(f, encoding="utf-8", errors="replace"):
            m = re.match(r"([0-9a-f]{64}) [ *](.+)", line.strip())
            if m:
                have.setdefault(m[1], os.path.basename(f)[:-7] + ".tar.zst")
    return have


def branch_items(branch, pat):
    """(ten luot -> manifest, {sha256 log tho trong nhanh})."""
    out, have = {}, {}
    for p in git("-c", "core.quotepath=off", "ls-tree", "-r", "--name-only", branch).decode("utf-8").splitlines():
        m = re.search(pat, p)
        if m:
            g = m.groupdict()
            out["/".join(x for x in (g.get("v"), g.get("r")) if x)] = json.loads(git("show", f"{branch}:{p}"))
        elif re.search(r"\.(log|json)(\.zst|\.gz)?$", p) and re.search(r"access\.log|/zeek/|/suricata/|eve\.json", p):
            have[sha(git("show", f"{branch}:{p}"))] = branch
    return out, have


def disk_hashes(*roots):
    have = {}
    for r in roots:
        for d, _, fs in os.walk(r):
            q = d.replace("\\", "/") + "/"
            if any("/" + x in q for x in RAW):
                for f in fs:
                    have.setdefault(sha_file(os.path.join(d, f)), q[:q.index("/", len(r) + 1)] if "/" in q[len(r) + 1:] else r)
    return have


def collect():
    R = "origin/results/"
    have = archive_hashes()
    have.update({k: v for k, v in disk_hashes("D:/round1_src", "D:/round2_src", "D:/round2_429_src").items() if k not in have})
    for p in glob.glob("D:/lab-cache/rawsha/*.txt"):                        # sha256sum tren VM, 15/12 (build/ con giu)
        for line in open(p, encoding="utf-8", errors="replace"):
            m = re.match(r"([0-9a-f]{64}) [ *](.+)", line.strip())
            if m:
                have.setdefault(m[1], f"{os.path.basename(p)[:-4]}:~/{m[2].split('/logs/')[0]} (chi 1 ban, chua luu tru)")
    exps = []

    def add(name, branches, pat, expect, keep=lambda k: True, note=""):
        runs = {}
        for b in branches:
            it, h = branch_items(b, pat)
            for k, v in h.items():
                have.setdefault(k, v)
            runs.update({f"{k}": (b, m) for k, m in it.items() if keep(k)})
        exps.append({"exp": name, "expect": expect, "runs": runs, "note": note})

    add("Vòng 0 (P4)", ["range-v2"], P4, 8)
    old = "exports/p4/archive/t04-s1_R40_pre-kernel-ts"                    # luot t04-s1 vong 0: ban luu tru rieng, co log
    have.update(disk_hashes(os.path.join(ROOT, old).replace("\\", "/")))
    exps[-1]["runs"]["t04-s1"] = (old, json.loads(git("show", f"range-v2:{old}/run_manifest.json")))
    for name, d, n in (("Vòng 1", "round1_src", 8), ("Vòng 2", "round2_src", 8), ("Vòng 2, chạy lại 429 (t03)", "round2_429_src", 2)):
        exps.append({"exp": name, "expect": n, "note": "", "runs": {
            p.replace("\\", "/").split("/")[2]: (f"D:/{d}", json.load(open(p, encoding="utf-8")))
            for p in glob.glob(f"D:/{d}/*/export/run_manifest.json")}})
    add("EV6", [R + "azure-ev6-20261211"], r"ev6_runs/(?P<r>r\d\d_\d\d)/run_manifest\.json$", 20)
    add("Pilot", [R + "may-nha-pilot-20261212", R + "azure-pilot-20261212"], P7, None)
    add("32b", [R + "azure-supp32b-20261214", R + "azure2-supp32b-20261214", R + "azure3-supp32b-20261214"], P7, 24,
        lambda k: k.split("/")[1] in ("fixed_low", "fixed_default", "fixed_aggressive"))
    # 32c/32d: may nha tren nhanh results, 3 VM ban keo ve D:/lab-cache/kpiq (nhanh results chua day len)
    s = {}
    for k, m in branch_items(R + "may-nha-supp32cd-20261215", P7)[0].items():
        s[k] = (R + "may-nha-supp32cd-20261215", m)
    for p in glob.glob("D:/lab-cache/kpiq/*/exports/p7/runs/*/*/run_manifest.json"):
        q = p.replace("\\", "/").split("/")
        s[f"{q[-3]}/{q[-2]}"] = (f"{q[3]} (kpiq)", json.load(open(p, encoding="utf-8")))
    for name, rx, n in (("32c B=1000", r"_B1000_k\d+$", 144), ("32d", r"_r[12]$", 144), ("supp32m", r"_r3$", 200)):
        exps.append({"exp": name, "expect": n, "runs": {k: v for k, v in s.items() if re.search(rx, k)}, "note": ""})
    return exps, have


NOTE = {
    "Vòng 0 (P4)": "39 tệp log của 7 biến thể bị ghi đè ngày 11/12 (`exports/gt_v3/incident_round0_logs.md`). Còn t04-s1 (bản lưu riêng).",
    "EV6": "19/20 lượt mất log thô (proxy, Suricata, Zeek) vì mọi lượt dựng chung `build/t01-s1`; chỉ còn lượt cuối r05_10. "
           "Còn lại mỗi lượt: ev6_row.json, waf_audit.log, policy_log, policy_result, run_manifest (sha256 của log đã mất).",
}


def pct(a, b):
    """Cat xuong 1 chu so thap phan (khong lam tron len)."""
    return f"{int(1000 * a / b) / 10:.1f}".replace(".", ",") + " %" if b else "—"


def render(rep, path):
    T = {k: sum(e[k] for e in rep) for k in ("n_results", "n_ok")}
    md = ["# Truy vết dữ liệu thô → kết quả (TASK 37a mục 3a)", "", "**Bổ sung sau pilot.** Một lượt *truy vết được* khi MỌI tệp log thô khai trong "
          "`run_manifest.json` (proxy, Zeek, Suricata) còn bản đúng sha256. Phần trăm cắt xuống một chữ số thập phân, không làm tròn lên. "
          "Danh sách từng lượt, thư mục dựng, commit và nơi lưu: `trace_t37.json`.", "",
          "| Thí nghiệm | Số lượt có kết quả | Truy vết được | % | Ghi chú |", "|---|---:|---:|---:|---|"]
    for e in rep:
        md.append(f"| {e['exp']} | {e['n_results']} | {e['n_ok']} | {pct(e['n_ok'], e['n_results'])} | {NOTE.get(e['exp'], '')} |")
    md += [f"| **Tổng** | **{T['n_results']}** | **{T['n_ok']}** | **{pct(T['n_ok'], T['n_results'])}** | |", "",
           f"Không tính supp32m: {sum(e['n_ok'] for e in rep if e['exp'] != 'supp32m')}/{sum(e['n_results'] for e in rep if e['exp'] != 'supp32m')}. 32c B=2500/5000/10000 (TASK 38) đang chạy, chưa tính.", "", "## Phần mất", "",
           "- Vòng 0: 7/8 lượt. Số vòng 0 theo GT v3 là bản xấp xỉ, tính từ fact đã commit.",
           "- EV6: 19/20 lượt. Kết luận EV6 dựa trên số đếm đã trích (`ev6_row.json`); không tính lại được từ cảnh báo gốc, trừ lượt r05_10.",
           "- Mọi lượt: sự kiện của bộ bắt gói trên bridge bị xoá theo chính sách sau khi ghi sha256 và số đếm, nên không kiểm lại được từng gói.", "",
           "## Kết quả không có lượt lab riêng", "", "| Kết quả | Tính từ | Truy vết |", "|---|---|---|",
           "| EV1, EV2, EV3 | Ảnh ghim digest, thiết kế và cấu hình range | Mã và manifest trong git; không có log lượt chạy |",
           "| EV4, EV5 | Vòng 0, 1, 2 | Theo các dòng vòng 0–2 ở trên |",
           "| EV7, EV8 | `exports/ev/ev7_heldout*.json`, `ev8.json`, hạt giống đã khoá | Tệp kết quả trong git; log khởi động không nằm trong phép kiểm này |",
           "| TASK 36 | Pilot, vòng 2, EV6, 32b | Script và đầu vào trong git; phần dùng EV6 chịu giới hạn mất log ở trên |", ""]
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(md))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "kpi", "trace_t37"))
    a = ap.parse_args()
    exps, have = collect()
    rep = []
    for e in exps:
        rows = {}
        for k, (src, m) in sorted(e["runs"].items()):
            ok, n, miss = status(m, have)
            rows[k] = {"src": src, "build": re.split(r"[\\/]", m.get("out", ""))[-1], "commit": m.get("commit"), "ok": ok, "n_raw": n,
                       "core_ok": ok or (n > 0 and not any(c in x for x in miss for c in CORE)),
                       "missing": miss, "where": sorted({have[h] for h in raw_files(m).values() if h in have})}
        n = e["expect"] if e["expect"] is not None else len(rows)
        rep.append({"exp": e["exp"], "n_results": n, "n_manifest": len(rows), "n_ok": sum(r["ok"] for r in rows.values()),
                    "n_core_ok": sum(r["core_ok"] for r in rows.values()),
                    "n_archived": sum(r["ok"] and not any("chua luu tru" in w for w in r["where"]) for r in rows.values()),
                    "runs": rows})
        print(e["exp"].encode("ascii", "replace").decode(), n, len(rows), rep[-1]["n_ok"], rep[-1]["n_core_ok"], rep[-1]["n_archived"],
              [(k, r["n_raw"], r["missing"][:3]) for k, r in rows.items() if not r["ok"]][:4])
    render(rep, a.out + ".md")
    with open(a.out + ".json.tmp", "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rep, fh, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(a.out + ".json.tmp", a.out + ".json")


if __name__ == "__main__":
    main()
