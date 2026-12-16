"""Manifest của bộ GT v3 dev trong gói bàn giao (SV duyệt 16/12/2026). CHỈ 8 biến thể dev; held-out không bao giờ vào repo.

    python scripts/gt_dev_manifest.py            # kiểm: mọi tệp khớp sha256, không thừa, không thiếu, không held-out
    python scripts/gt_dev_manifest.py --write    # dựng lại exports/gt_v3/MANIFEST_dev.json
"""
import argparse
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = os.path.join(ROOT, "exports", "gt_v3", "may-nha")
OUT = os.path.join(ROOT, "exports", "gt_v3", "MANIFEST_dev.json")
DEV = [f"t0{t}-s{s}" for t in (1, 2, 3, 4) for s in (1, 2)]
HELD = re.compile(r"(^|[^a-z0-9])(t05|t06|n01)([^0-9]|$)|held-?_?out", re.I)
META = {"schema": "range-v2/gt_dev_manifest/1", "gt": "GT v3 (range-v2/gt/3.1)", "dac_ta": "notes/gt_v3_spec.md",
        "commit_bo_dung": {"lab": "7469006", "hoan_thien_A-E": "fd98938"}, "nguon": "origin/results/may-nha-gt3-20261211@50df12d",
        "dung_de_cham": "<biến thể>/run1/gt_v3_final.json + audit.jsonl", "ghi_chu": "sha256 trên byte LF (.gitattributes: exports/** eol=lf)"}


def files():
    out = {}
    for d, _, fs in os.walk(BASE):
        for f in fs:
            p = os.path.join(d, f)
            with open(p, "rb") as fh:
                b = fh.read()
            out[os.path.relpath(p, BASE).replace(os.sep, "/")] = {"sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b)}
    return dict(sorted(out.items()))


def problems(have, want):
    bad = [f"held-out: {p}" for p in have if HELD.search(p)]
    bad += [f"ngoài 8 biến thể dev: {p}" for p in have if "/" in p and p.split("/")[0] not in DEV]
    bad += [f"thiếu: {p}" for p in want if p not in have] + [f"thừa: {p}" for p in have if p not in want]
    return bad + [f"lệch sha256: {p}" for p in want if p in have and have[p] != want[p]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    have = files()
    if a.write:
        if problems(have, have):
            raise SystemExit("\n".join(problems(have, have)))
        with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({**META, "bien_the": DEV, "so_tep": len(have), "bytes": sum(x["bytes"] for x in have.values()), "tep": have}, fh, ensure_ascii=False, indent=1)
            fh.write("\n")
    with open(OUT, encoding="utf-8") as fh:
        bad = problems(have, json.load(fh)["tep"])
    print(f"{len(have)} tệp, {sum(x['bytes'] for x in have.values())} byte:", "ĐẠT" if not bad else "TRƯỢT")
    print("\n".join(bad[:20]))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
