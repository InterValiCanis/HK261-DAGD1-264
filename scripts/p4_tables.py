"""Chuoi bam log -> bang (P8), buoc 3: sinh bang tu CSV CHI KHI hash khop.

    python scripts/p4_tables.py [exports/p4/tables/runs.csv] [--deep]

Kiem: sha256(CSV) == csv_sha256 trong <csv>.chain.json; --deep: them moi dau vao (run_manifest, lib_result, gt,
attacker_facts, lib_audit) van co sha256 nhu luc trich xuat. Sai -> HashChainError (exit 1), KHONG sinh bang.
"""
import csv
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class HashChainError(RuntimeError):
    pass


def _sha(p):
    """Cung quy uoc voi p4_extract: sha256 tren byte da chuan hoa CRLF -> LF (bat bien qua Git checkout)."""
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


def verify(csv_path, deep=False, base=ROOT):
    cp = csv_path + ".chain.json"
    if not os.path.exists(cp):
        raise HashChainError(f"thieu {os.path.basename(cp)}: CSV khong co nguon goc")
    chain = json.load(open(cp, encoding="utf-8"))
    got = _sha(csv_path)
    if got != chain["csv_sha256"]:
        raise HashChainError(f"CSV bi sua: sha256 {got[:16]} != {chain['csv_sha256'][:16]}")
    if deep:
        for rel, h in chain["inputs"].items():
            p = os.path.join(base, rel)
            if not os.path.exists(p):
                raise HashChainError(f"dau vao bien mat: {rel}")
            if _sha(p) != h:
                raise HashChainError(f"dau vao bi sua sau trich xuat: {rel}")
    return chain


def render(csv_path, deep=False, base=ROOT):
    chain = verify(csv_path, deep, base)
    with open(csv_path, encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    cols = ["variant", "mode", "K_eff", "macro", "micro", "U_a1", "U_a2", "macro_relaxed", "U_relaxed_a1", "relaxed_found",
            "relaxed_source", "C_lib", "wall_s", "effective_rate_issue",
            "worker_net_max_1s", "nuclei_net_max_1s", "audit_verified", "commit"]
    md = [f"# Bang run P4 (sinh tu `{chain['csv']}`, sha256 {chain['csv_sha256'][:16]}, "
          f"trich xuat boi `{chain['extract_script']}` sha256 {chain['extract_script_sha256'][:16]})", "",
          "| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        md.append("| " + " | ".join((r.get(c) or "")[:12] if c == "commit" else (r.get(c) or "") for c in cols) + " |")
    out = os.path.splitext(csv_path)[0] + ".md"
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    return out


if __name__ == "__main__":
    args = [x for x in sys.argv[1:] if not x.startswith("--")]
    p = args[0] if args else os.path.join(ROOT, "exports", "p4", "tables", "runs.csv")
    try:
        print(render(p, deep="--deep" in sys.argv))
    except HashChainError as e:
        print(f"TU CHOI: {e}", file=sys.stderr)
        sys.exit(1)
