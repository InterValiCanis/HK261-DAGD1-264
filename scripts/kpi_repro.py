"""TASK 30e: KPI tái lập — bảng ghim (image, công cụ, ruleset, wordlist, Python deps), % thí nghiệm GĐ1 có script+config
trong repo, lệnh tái tạo bảng/hình chính. OFFLINE (đọc repo + git; không dựng lab).

    python scripts/kpi_repro.py [--lib-commit 8c5fa25] [--pip-freeze <file>] [--tool-versions <json>]
        -> exports/kpi/repro.{md,json}

Phiên bản công cụ đo trực tiếp từ image đã ghim (docker run --network none ... -version) và truyền vào qua
--tool-versions (json); không có -> NA. SBOM: đọc exports/kpi/sbom/index.json (scripts/kpi_sbom.py, TASK 32g).
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.lib import storage as ST  # noqa: E402

OUT = os.path.join(ROOT, "exports", "kpi", "repro")
DIGEST = re.compile(r"([a-z0-9][a-z0-9_./-]*)@sha256:([0-9a-f]{64})")

# Thí nghiệm GĐ1 -> (script, cấu hình / đầu vào khai báo). Nhánh: rv = range-v2, lib = round2-prep (thư viện + hàng đợi).
EXPERIMENTS = [
    ("EV4 độ phủ thư viện (vòng 2) + EV5 chi phí", "rv", ["scripts/p4_run.py", "scripts/p4_round2_summary.py"],
     ["range/catalog.yaml", "range/templates", "exports/p4/wordlists.json", "exports/p4/nuclei_allowlist.json",
      "range/catalog/library_changelog.md"]),
    ("EV4 chạy lại t03 sau AIMD (TASK 28)", "lib", ["scripts/p4_run.py", "scripts/run_queue.py"],
     ["range/catalog/library_changelog.md"]),            # hàng đợi tay (queues/ gitignore): mỗi job = p4_run.py t03:N
    ("EV6 phòng thủ có trạng thái", "rv", ["scripts/ev6_run.py", "scripts/ev6_component.py"],
     ["range/catalog/defense_changelog.md"]),
    ("EV7 6 topology / held-out smoke", "rv", ["scripts/p6_heldout_smoke.py", "range/gen/v2/generate.py"],
     ["range/templates", "range/catalog_heldout.yaml"]),
    ("EV8 biến thể theo hạt giống", "rv", ["scripts/ev8_seeds.py"], ["range/templates"]),
    ("Hiệu chuẩn 3 máy (t01-s1)", "rv", ["scripts/calibrate.py", "scripts/compare_runs.py"],
     ["notes/multi_machine.md"]),
    ("GT v3", "rv", ["scripts/gt_v3_build.py", "scripts/gt_v3_apply.py", "scripts/gt_v3_21d.py"],
     ["notes/gt_v3_spec.md", "range/catalog/gt/v3_params.yaml"]),
    ("Pilot P7 (12 baseline × 4 B × 8 biến thể)", "lib", ["scripts/p7_run.py", "scripts/run_queue.py",
                                                          "scripts/shard_jobs.py", "scripts/p7_policy_tables.py"],
     ["exports/p7/policy_tables.json", "notes/baselines_spec.md"]),   # queues/ (gitignore) sinh bằng shard_jobs.py pilot2
    ("Bảng 429 / mục bỏ sót vòng 2", "rv", ["scripts/p4_round2_429.py", "scripts/p4_round2_missed.py"], []),
    ("Cận trên U*(B) (30b)", "rv", ["scripts/p7_ustar.py"], []),
    ("KPI lineage / an toàn / tái lập (30c–30e)", "rv",
     ["scripts/kpi_lineage.py", "scripts/kpi_safety.py", "scripts/kpi_repro.py"], []),
    ("Canary + capability", "rv", ["scripts/canary_check.py"], ["exports/p4/diag/canary_check.json"]),
]

REPRO_CMDS = [
    ("Bảng hiệu chuẩn (tab:calib)", "python scripts/calibrate.py ; python scripts/compare_runs.py --calib <run máy A> "
     "<run máy B>", "exports/p4/diag/calib_compare.{md,json}"),
    ("Quy mô GT v3 (tab:gt-v3)", "python scripts/gt_v3_build.py ; python scripts/gt_v3_apply.py",
     "exports/gt_v3/…"),
    ("Độ phủ vòng 2 (tab:ceil)", "python scripts/p4_round2_summary.py --src <gom results/*-round2-*>",
     "exports/p4/round2/summary.{md,json}"),
    ("Độ phủ t03 sau AIMD", "python scripts/p4_round2_summary.py --src <results/*-round2-429-*> --out "
     "exports/p4/round2/summary_t03_aimd --title …", "exports/p4/round2/summary_t03_aimd.{md,json}"),
    ("Bảng 429", "python scripts/p4_round2_429.py --src …", "exports/p4/round2/…"),
    ("Mục dự báo chưa thu (RESULT 29)", "python scripts/p4_round2_missed.py --src …", "exports/p4/round2/…"),
    ("EV6 (tab:ev6)", "python scripts/ev6_run.py (Azure, 10 lần × 2 tốc độ)", "exports/ev6/…"),
    ("Cận trên U*(B)", "python scripts/p7_ustar.py --src <round2> --src429 <round2_429> [--pilot "
     "exports/p7/pilot_summary.json]", "exports/p7/ustar.{md,json}"),
    ("Pilot P7 (bảng baseline, recall–ngân sách, Pareto)", "python scripts/run_queue.py queues/pilot2/<máy>.yaml "
     "--machine <máy> ; chấm 30a", "exports/p7/pilot_summary.{md,json}, exports/p7/figs/*.pdf (30a, sau pilot)"),
    ("KPI lineage", "python scripts/kpi_lineage.py --round2 … --round2-429 … --pilot …", "exports/kpi/lineage.{md,json}"),
    ("KPI an toàn", "python scripts/kpi_safety.py --round2 … --pilot … --tests <pytest -rA> --tests-commit <sha>",
     "exports/kpi/safety.{md,json}"),
    ("KPI tái lập", "python scripts/kpi_repro.py --pip-freeze … --tool-versions …", "exports/kpi/repro.{md,json}"),
    ("SBOM (TASK 32g)", "python scripts/kpi_sbom.py", "exports/kpi/sbom/{index.md,index.json,*.spdx.json.gz}"),
]


def sha_lf(p):
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


def git(*a, cwd=ROOT):
    return subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True).stdout


def images():
    """Mọi image@sha256 trong catalog (mục tiêu), compose (cảm biến/proxy/DNS/WAF), runner (worker/Nuclei), adapter."""
    srcs = ["range/catalog.yaml", "range/catalog_heldout.yaml", "range/gen/compose.py", "src/reconf/lib/runner.py",
            "scripts/gt_oracle.py", "src/reconf/actions/naabu.py", "src/reconf/actions/http_probe.py",
            "src/reconf/actions/nuclei.py", "src/reconf/actions/passive_dns.py"]
    out = {}
    for s in srcs:
        p = os.path.join(ROOT, s)
        if not os.path.exists(p):
            continue
        for ln in open(p, encoding="utf-8"):
            for name, dg in DIGEST.findall(ln):
                out.setdefault(f"{name}@sha256:{dg}", set()).add(s)
    role = {}
    for k, v in out.items():
        r = ("mục tiêu" if any("catalog" in x for x in v) else "cảm biến/hạ tầng" if "range/gen/compose.py" in v
             else "worker/Nuclei/oracle" if any(x in v for x in ("src/reconf/lib/runner.py", "scripts/gt_oracle.py"))
             else "adapter cũ (baseline v1)")
        role[k] = {"role": r, "pinned_in": sorted(v)}
    return dict(sorted(role.items(), key=lambda kv: (kv[1]["role"], kv[0])))


def wordlists():
    w = json.load(open(os.path.join(ROOT, "exports", "p4", "wordlists.json"), encoding="utf-8"))
    out = {"manifest": "exports/p4/wordlists.json", "manifest_sha256_lf": sha_lf(os.path.join(ROOT, "exports", "p4",
                                                                                               "wordlists.json")),
           "seclists_repo": w.get("seclists_repo"), "seclists_commit": w.get("commit"),
           "lists": {k: {"source": v["source"], "n": v["n"], "sha256": v["sha256"]} for k, v in w["lists"].items()},
           "repo_lists": {}}
    wd = os.path.join(ROOT, "range", "wordlists")
    for f in sorted(os.listdir(wd)):
        out["repo_lists"][f"range/wordlists/{f}"] = sha_lf(os.path.join(wd, f))
    return out


def rulesets():
    n = json.load(open(os.path.join(ROOT, "exports", "p4", "nuclei_allowlist.json"), encoding="utf-8"))
    et = os.path.join(ROOT, "range", "rules", "et-open", "emerging.rules.tar.gz")
    crs = os.path.join(ROOT, "range", "rules", "crs")
    return {"nuclei_templates": {"repo": n["repo"], "tag": n["tag"], "commit": n["commit"], "rule": n["rule"],
                                 "allowlist": "exports/p4/nuclei_allowlist.json",
                                 "allowlist_sha256_lf": sha_lf(os.path.join(ROOT, "exports", "p4",
                                                                            "nuclei_allowlist.json")),
                                 "groups": {g: len(v) for g, v in n["groups"].items()}},
            "suricata_et_open": {"file": "range/rules/et-open/emerging.rules.tar.gz",
                                 "sha256": hashlib.sha256(open(et, "rb").read()).hexdigest() if os.path.exists(et)
                                 else None},
            "crs": {"files": {f"range/rules/crs/{f}": sha_lf(os.path.join(crs, f)) for f in sorted(os.listdir(crs))},
                    "image": "owasp/modsecurity-crs (digest trong bảng image)", "paranoia": "BLOCKING_PARANOIA=1, "
                    "DETECTION_PARANOIA=2 (range/gen/TOOLS.md)"},
            "zeek": {"policy": "image zeek/zeek 6.0.4 (policy/misc/scan.zeek; range/catalog/defense_changelog.md)"}}


def exists_in(branch, path):
    if branch == "rv":
        return os.path.exists(os.path.join(ROOT, path)) or bool(git("ls-tree", "HEAD", "--", path).strip())
    return bool(git("ls-tree", "-r", "--name-only", LIB_REF, "--", path).strip())


LIB_REF = "origin/round2-prep"


def experiments():
    out = []
    for name, br, scripts, cfgs in EXPERIMENTS:
        miss = [p for p in scripts + cfgs if not exists_in(br, p)]
        out.append({"experiment": name, "branch": "range-v2" if br == "rv" else "round2-prep", "scripts": scripts,
                    "configs": cfgs, "missing": miss, "ok": not miss})
    return out


GT3_BRANCH = "origin/results/may-nha-gt3-20261211"


def gt_v3():
    """GT v3 dùng để chấm (exports/gt_v3/may-nha/<v>/run1/gt_v3_final.json): không theo dõi trên range-v2, nằm trên
    nhánh kết quả GT3_BRANCH -> đối chiếu sha256 bản làm việc với bản trên nhánh."""
    out = {}
    base = os.path.join(ROOT, "exports", "gt_v3", "may-nha")
    for v in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        p = os.path.join(base, v, "run1", "gt_v3_final.json")
        if not os.path.exists(p):
            continue
        rel = f"exports/gt_v3/may-nha/{v}/run1/gt_v3_final.json"
        loc = hashlib.sha256(open(p, "rb").read()).hexdigest()
        br = subprocess.run(["git", "show", f"{GT3_BRANCH}:{rel}"], cwd=ROOT, capture_output=True).stdout
        out[v] = {"file": rel, "sha256": loc, "on_branch": GT3_BRANCH.replace("origin/", ""),
                  "branch_match": bool(br) and hashlib.sha256(br).hexdigest() == loc}
    return out


def sbom():
    """TASK 32g: đọc exports/kpi/sbom/index.json (scripts/kpi_sbom.py, syft ghim digest trong container); không có -> NA."""
    idx = os.path.join(ROOT, "exports", "kpi", "sbom", "index.json")
    if not os.path.exists(idx):
        return {"tool": None, "status": "NA — chưa chạy scripts/kpi_sbom.py"}
    with open(idx, encoding="utf-8") as f:
        d = json.load(f)
    items = d["items"]
    ok = [k for k, v in items.items() if v.get("status") == "ok"]
    return {"tool": d["tool"], "items": len(items), "ok": len(ok),
            "packages": sum(items[k]["packages"] for k in ok),
            "status": f"{len(ok)}/{len(items)} SBOM (SPDX 2.3, gzip) bằng `{d['tool']['image']}` (syft "
                      f"{d['tool']['version']}): {len(ok) - 1} image ghim + mã repo (requirements đã commit; "
                      "range/gen/requirements.txt chỉ có PyYAML>=6.0 không ghim -> syft bỏ qua). Danh sách + số gói: "
                      "exports/kpi/sbom/index.md; lệnh `python scripts/kpi_sbom.py`."}


def _md_table(head, rows):
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(map(str, r)) + " |"
                                                                           for r in rows]


def render(res):
    L = ["# KPI tái lập (TASK 30e)", "",
         f"Commit range-v2: `{res['commit_rv']}`; commit thư viện (round2-prep, pilot): `{res['commit_lib']}`. "
         "Image ghim theo digest; image tự build (minio, petclinic, caddy-ratelimit) là digest OCI index trên kho "
         "containerd — phân phối bản gốc qua scripts/export_canon_images.py (không tái lập bit-cho-bit bằng build lại).",
         "", f"**Thí nghiệm GĐ1 có script + cấu hình trong repo: {res['exp_ok']}/{res['exp_n']} = "
         f"{res['exp_pct']}%**.", "", "## Image (digest)", ""]
    L += _md_table(["vai trò", "image@digest", "ghim tại"],
                   [(v["role"], f"`{k}`", ", ".join(v["pinned_in"])) for k, v in res["images"].items()])
    L += ["", "## Phiên bản công cụ (đo trong image đã ghim, --network none)", ""]
    L += _md_table(["công cụ", "phiên bản", "nguồn"], [(k, v.get("version"), v.get("how")) for k, v in
                                                       res["tool_versions"].items()] or [("NA", "", "")])
    R = res["rulesets"]
    L += ["", "## Ruleset / template", "",
          f"- Nuclei templates: {R['nuclei_templates']['repo']} tag {R['nuclei_templates']['tag']} commit "
          f"`{R['nuclei_templates']['commit']}`; luật chọn: {R['nuclei_templates']['rule']}; allowlist "
          f"{R['nuclei_templates']['allowlist']} sha256(LF) `{R['nuclei_templates']['allowlist_sha256_lf']}`, nhóm "
          f"{R['nuclei_templates']['groups']}.",
          f"- Suricata ET Open: {R['suricata_et_open']['file']} sha256 `{R['suricata_et_open']['sha256']}`.",
          "- CRS: " + "; ".join(f"{k} `{v}`" for k, v in R["crs"]["files"].items()) + f"; {R['crs']['paranoia']}.",
          f"- Zeek: {R['zeek']['policy']}.", "", "## Wordlist (sha256 nội dung LF)", "",
          f"SecLists {res['wordlists']['seclists_repo']} @ `{res['wordlists']['seclists_commit']}`; manifest "
          f"{res['wordlists']['manifest']} sha256(LF) `{res['wordlists']['manifest_sha256_lf']}`.", ""]
    L += _md_table(["id", "nguồn SecLists", "số dòng", "sha256"],
                   [(k, v["source"], v["n"], f"`{v['sha256']}`") for k, v in res["wordlists"]["lists"].items()])
    L += [""] + _md_table(["file trong repo", "sha256 (LF)"], [(k, f"`{v}`") for k, v in
                                                               res["wordlists"]["repo_lists"].items()])
    L += ["", "## GT v3 dùng để chấm", "", "Không theo dõi trên range-v2; bản gốc trên nhánh kết quả — đối chiếu sha256:", ""]
    L += _md_table(["biến thể", "file", "sha256", "nhánh", "khớp"],
                   [(v, x["file"], f"`{x['sha256'][:16]}…`", x["on_branch"], "có" if x["branch_match"] else "KHÔNG")
                    for v, x in res["gt_v3"].items()])
    L += ["", "## Python", "", res["python"]["note"], ""]
    L += [f"- {k}: {v}" for k, v in res["python"]["key"].items()]
    L += ["", f"Toàn bộ pip freeze máy nhà: {res['python']['freeze_file']} ({res['python']['n_freeze']} gói).", "",
          "## Thí nghiệm GĐ1 → script + cấu hình", ""]
    L += _md_table(["thí nghiệm", "nhánh", "script", "cấu hình", "đủ"],
                   [(e["experiment"], e["branch"], ", ".join(e["scripts"]), ", ".join(e["configs"]) or "—",
                     "có" if e["ok"] else "THIẾU " + ", ".join(e["missing"])) for e in res["experiments"]])
    L += ["", "Ghi chú: thư mục queues/ (gitignore) được sinh từ scripts/shard_jobs.py (plan pilot2); 24 job t04-s1 chuyển "
          "từ máy nhà sang Azure (13/12) ghi trong exports/queue/pilot2/may-nha.withdrawn.json và hàng pilot2x — đóng gói "
          "vào results/*-pilot-*. Hàng đợi chạy lại t03 (TASK 28) là hàng tay: mỗi job = p4_run.py t03:N, lệnh và commit "
          "ghi trong run_manifest của results/*-round2-429-*.", "", "## Lệnh tái tạo bảng/hình chính", ""]
    L += _md_table(["bảng/hình", "lệnh", "đầu ra"], [(a, f"`{b}`", c) for a, b, c in REPRO_CMDS])
    L += ["", f"## SBOM", "", res["sbom"]["status"], ""]
    return "\n".join(L) + "\n"


def main(argv=None):
    global LIB_REF
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib-ref", default=LIB_REF)
    ap.add_argument("--pip-freeze")
    ap.add_argument("--tool-versions")
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    LIB_REF = a.lib_ref
    exps = experiments()
    key = {}
    freeze_rel, nf = None, 0
    if a.pip_freeze and os.path.exists(a.pip_freeze):
        lines = [x.strip() for x in open(a.pip_freeze, encoding="utf-8") if x.strip()]
        nf = len(lines)
        dst = os.path.join(os.path.dirname(a.out), "pip_freeze_may-nha.txt")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        ST.write_text_atomic(dst, "\n".join(lines) + "\n")
        freeze_rel = "exports/kpi/pip_freeze_may-nha.txt"
        for x in lines:
            n = x.split("==")[0].lower()
            if n in ("pyyaml", "pytest", "zstandard", "scipy", "numpy", "matplotlib"):
                key[n] = x
    req = os.path.join(ROOT, "range", "gen", "requirements.txt")
    res = {"commit_rv": git("rev-parse", "HEAD").strip(), "commit_lib": git("rev-parse", a.lib_ref).strip(),
           "images": images(), "tool_versions": json.load(open(a.tool_versions, encoding="utf-8"))
           if a.tool_versions else {}, "rulesets": rulesets(), "wordlists": wordlists(),
           "python": {"note": f"Host: Python {sys.version.split()[0]} (máy nhà); worker chạy trong image python ghim "
                              "(phiên bản trong bảng công cụ), chỉ dùng thư viện chuẩn. range/gen/requirements.txt: "
                              + (open(req, encoding='utf-8').read().strip().replace(chr(10), ', ')
                                 if os.path.exists(req) else "NA") + ". Phân tích offline (30b, hình 30a): venv riêng "
                              "scipy/numpy/matplotlib/zstandard.", "key": key, "freeze_file": freeze_rel,
                      "n_freeze": nf},
           "gt_v3": gt_v3(), "experiments": exps, "exp_n": len(exps), "exp_ok": sum(e["ok"] for e in exps),
           "repro_cmds": REPRO_CMDS, "sbom": sbom()}
    res["exp_pct"] = round(100 * res["exp_ok"] / res["exp_n"], 1)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    ST.write_json_atomic(a.out + ".json", res)
    ST.write_text_atomic(a.out + ".md", render(res))
    print(res["exp_ok"], "/", res["exp_n"], [e["missing"] for e in exps if not e["ok"]], len(res["images"]), "image")


if __name__ == "__main__":
    main()
