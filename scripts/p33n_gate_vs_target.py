"""33b-native: so số request HTTP(S) cổng ghi với số proxy đích ghi ở từng lượt, OFFLINE (dấu hiệu hạn chế A, B; hậu kiểm 14, 15).
    python scripts/p33n_gate_vs_target.py --src <gốc có exports/ và build/> --out <json>"""
import argparse
import io
import json
import os
import sys
from collections import Counter

import zstandard

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cc_33n_gate as N  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--src", required=True)
ap.add_argument("--out", required=True)
a = ap.parse_args()
res = []
for p in ("basic", "moderate"):
    for v in [f"t0{t}-s{s}" for t in (1, 2, 3, 4) for s in (1, 2)]:
        d = os.path.join(a.src, "exports", "p7", "legacy", v, f"autorecon_{p}_native")
        b = os.path.join(a.src, json.load(open(os.path.join(d, "run.json"), encoding="utf-8"))["build_dir"])
        px = json.load(open(os.path.join(b, "resolved_manifest.json"), encoding="utf-8"))["proxy"]
        tls = set(px["tls_listen"])
        rows = [json.loads(x) for x in open(os.path.join(d, "gate", "gate_audit.jsonl"), encoding="utf-8")]
        L = io.TextIOWrapper(zstandard.ZstdDecompressor().stream_reader(open(os.path.join(b, "logs", "proxy", "access.log.zst"), "rb")),
                             encoding="utf-8", errors="replace").read().splitlines()
        n = Counter()
        for ln in L:
            if N.RN._client_of(ln) == N.RN.ATTACKER_IP:
                q = json.loads(ln)
                n["https" if (q.get("RequestScheme") or q.get("scheme")) == "https" or (q.get("request") or {}).get("tls") else "http"] += 1
        pg = N.pages(rows, L, px["ip"], tls, N.RN.ATTACKER_IP)
        gp = sum(r.get("unit") == "http" and r.get("decision") == "allow" and r["dst"] == px["ip"] and r["dport"] not in tls for r in rows)
        res.append({"variant": v, "preset": p, "proxy": px["app"], "gate_https": pg["gate"], "target_https": n["https"], "gate_http": gp, "target_http": n["http"],
                    "https_pages_missing_at_target": pg["lost_pages"], "examples": pg["lost_examples"][:5],
                    "gate_errors": {f"{k[0]}:{k[1]}": c for k, c in Counter((r.get("reason"), r.get("dport")) for r in rows if r.get("decision") == "error").items()}})
        print({k: x for k, x in res[-1].items() if k != "gate_errors"}, flush=True)
json.dump(res, open(a.out, "w", encoding="utf-8", newline="\n"), ensure_ascii=False, indent=1)
