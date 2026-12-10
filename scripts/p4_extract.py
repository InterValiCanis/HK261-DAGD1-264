"""Chuoi bam log -> bang (P8), buoc 2: trich xuat run_manifest + ket qua -> CSV kem sha256.

    python scripts/p4_extract.py [--exp exports/p4] [--out exports/p4/tables/runs.csv]

Chuoi: run_manifest.json (commit, hash cau hinh thu vien, hash allowlist Nuclei, neo AuditLog)
       -> script nay (sha256 cua chinh no ghi vao chuoi)
       -> runs.csv + runs.csv.chain.json {csv_sha256, extract_script_sha256, inputs: {duong dan: sha256}}
       -> scripts/p4_tables.py (TU CHOI CSV/dau vao co hash khong khop).
Neo AuditLog: run co lib_audit.jsonl -> kiem verify_with_anchor() voi anchors/audit_anchors.jsonl; run truoc P8 chua
co AuditLog -> cot audit_anchor_head rong, audit_verified = "khong_co" (khong gia mao la da kiem).
"""
import csv
import glob
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from reconf.gateway.audit import AuditLog  # noqa: E402
from reconf.lib import score as SC  # noqa: E402

ANCHORS = os.path.join(ROOT, "anchors", "audit_anchors.jsonl")
FIELDS = ["variant", "mode", "commit", "manifest_sha256", "run_manifest_sha256", "library_config_sha256",
          "nuclei_allowlist_sha256", "audit_anchor_head", "audit_verified", "K_eff", "macro", "micro", "U_a1", "U_a2",
          "macro_relaxed", "U_relaxed_a1", "relaxed_found", "relaxed_source", "C_lib", "wall_s", "effective_rate_issue", "decide_s", "issue_s", "worker_net_max_1s", "nuclei_net_max_1s"]


def sha256_file(p):
    """sha256 tren byte da chuan hoa dong ket thuc (CRLF -> LF): Git checkout file van ban theo eol cua may
    (.gitattributes: exports/** text=auto eol=lf) -> hash phai bat bien qua checkout. File nhi phan khong co CRLF
    co nghia nen khong bi anh huong o day (chuoi bam chi gom JSON/JSONL/CSV)."""
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


def _rel(p, base):
    return os.path.relpath(p, base).replace(os.sep, "/")


def manifest_path(exp, d):
    """run_manifest cua bien the: trong export; neu run truoc khi manifest duoc chep vao export (t04-s1) thi ban
    trong archive/<bien the>_*/ (ban luu tru CHINH THUC cua cung run)."""
    p = os.path.join(exp, d, "run_manifest.json")
    if os.path.isfile(p):
        return p
    adir = os.path.join(exp, "archive")
    for a in sorted(os.listdir(adir)) if os.path.isdir(adir) else []:
        q = os.path.join(adir, a, "run_manifest.json")
        if a.startswith(d + "_") and os.path.isfile(q):
            return q
    return None


def row_for(edir, anchors=ANCHORS, mp=None):
    """Mot dong CSV + {duong dan dau vao: sha256} cho thu muc export cua mot bien the."""
    mp = mp or os.path.join(edir, "run_manifest.json")
    man = json.load(open(mp, encoding="utf-8"))
    inputs = {mp: sha256_file(mp)}
    lr_p = os.path.join(edir, "lib_result.json")
    lr = json.load(open(lr_p, encoding="utf-8")) if os.path.exists(lr_p) else {}
    if lr:
        inputs[lr_p] = sha256_file(lr_p)
    met = {}
    gp, fp = os.path.join(edir, "gt.json"), os.path.join(edir, "attacker_facts.json")
    if os.path.exists(gp) and os.path.exists(fp):
        inputs[gp], inputs[fp] = sha256_file(gp), sha256_file(fp)
        gt, facts = json.load(open(gp, encoding="utf-8")), json.load(open(fp, encoding="utf-8"))
        fd = {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in facts}
        rp, ap_r = os.path.join(edir, "gt_relaxed.json"), os.path.join(edir, "attacker_relaxed.json")
        rd, rsrc = {}, "khong_co"
        if os.path.exists(ap_r):
            inputs[ap_r] = sha256_file(ap_r)
            rl = json.load(open(ap_r, encoding="utf-8"))
            rd = {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in rl}
            rsrc = "log_tai_dung" if any((f.get("attrs") or {}).get("reconstructed_from") for f in rl) else "run"
        met = SC.recall(gt, fd, relaxed_facts=rd, mode="strict")[0]
        if os.path.exists(rp):
            inputs[rp] = sha256_file(rp)
            rgt = json.load(open(rp, encoding="utf-8"))
            rmet = SC.recall(rgt, fd, relaxed_facts=rd, mode="relaxed")[0]
            rf = SC.relaxed_found(rgt, gt, fd, rd)
            met.update({"macro_relaxed": rmet["macro"], "U_relaxed_a1": rmet["U"]["1"],
                        "relaxed_found": f"{rf['found']}/{rf['tier_total']}",
                        "relaxed_source": rsrc})
    anc = man.get("audit_anchor") or lr.get("audit_anchor") or {}
    ver = "khong_co"
    ap = os.path.join(edir, "lib_audit.jsonl")
    if os.path.exists(ap):
        inputs[ap] = sha256_file(ap)
        extra = sorted(glob.glob(os.path.join(os.path.dirname(anchors), "*.jsonl")))   # neo moi may + neo cu
        ver = "ok" if AuditLog(ap, anchor_path=anchors, read_anchor_paths=extra).verify_with_anchor() else "SAI"
    tm = man.get("timing") or lr.get("timing") or {}
    rc = man.get("rate_check") or {}
    row = {"variant": man.get("variant") or os.path.basename(os.path.normpath(edir)), "mode": man.get("mode") or "",
           "commit": man.get("commit") or "",
           "manifest_sha256": man.get("manifest_sha256"), "run_manifest_sha256": inputs[mp],
           "library_config_sha256": man.get("library_config_sha256"),
           "nuclei_allowlist_sha256": man.get("nuclei_allowlist_sha256") or "",
           "audit_anchor_head": anc.get("head", ""), "audit_verified": ver,
           "K_eff": met.get("K_eff", ""), "macro": met.get("macro", ""), "micro": met.get("micro", ""),
           "U_a1": (met.get("U") or {}).get("1", ""), "U_a2": (met.get("U") or {}).get("2", ""),
           "macro_relaxed": met.get("macro_relaxed", ""), "U_relaxed_a1": met.get("U_relaxed_a1", ""),
           "relaxed_found": met.get("relaxed_found", ""), "relaxed_source": met.get("relaxed_source", ""),
           "C_lib": lr.get("C_lib_actual", ""), "wall_s": lr.get("wall_s", ""),
           "effective_rate_issue": tm.get("effective_rate_issue", ""), "decide_s": tm.get("decide_s", ""),
           "issue_s": tm.get("issue_s", ""), "worker_net_max_1s": rc.get("worker_net_max_1s", ""),
           "nuclei_net_max_1s": rc.get("nuclei_net_max_1s", "")}
    return row, inputs


def extract(exp, out, anchors=ANCHORS, base=ROOT):
    rows, inputs = [], {}
    for d in sorted(os.listdir(exp)):
        edir = os.path.join(exp, d)
        mp = manifest_path(exp, d) if os.path.isfile(os.path.join(edir, "lib_result.json")) else None
        if mp:
            r, i = row_for(edir, anchors, mp)
            rows.append(r)
            inputs.update(i)
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    chain = {"schema": "range-v2/hash_chain/1", "hash": "sha256(byte, CRLF->LF)", "csv": _rel(out, base),
             "csv_sha256": sha256_file(out),
             "extract_script": _rel(os.path.abspath(__file__), ROOT),
             "extract_script_sha256": sha256_file(os.path.abspath(__file__)),
             "anchors": _rel(anchors, base), "inputs": {_rel(p, base): h for p, h in sorted(inputs.items())},
             "rows": len(rows)}
    with open(out + ".chain.json", "w", encoding="utf-8") as fh:
        json.dump(chain, fh, indent=1, sort_keys=True)
    return chain


if __name__ == "__main__":
    a = sys.argv
    exp = a[a.index("--exp") + 1] if "--exp" in a else os.path.join(ROOT, "exports", "p4")
    out = a[a.index("--out") + 1] if "--out" in a else os.path.join(ROOT, "exports", "p4", "tables", "runs.csv")
    c = extract(exp, out)
    print(json.dumps({"rows": c["rows"], "csv_sha256": c["csv_sha256"]}))
