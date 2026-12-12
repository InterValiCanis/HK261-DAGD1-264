"""TASK 28 muc 2: so phan hoi 429 attacker nhan trong MOI run vong 2 (log proxy caddy/traefik/nginx + Zeek http.log),
dung CHINH gt_v3_signal_audit.http_requests. 429 = 0 -> hanh vi worker moi (AIMD) y het -> giu ket qua; > 0 -> chay lai.

    python scripts/p4_round2_429.py <v>=<build_dir> ... [--out exports/p4/round2/429_table]
"""
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts"), os.path.join(ROOT, "range", "gen")]
from reconf.lib import storage as ST  # noqa: E402
import gt_v3_signal_audit as SA  # noqa: E402


def count(build):
    m = json.load(open(os.path.join(build, "resolved_manifest.json"), encoding="utf-8"))
    atk = m["slot"]["roles"]["attacker"]
    reqs = SA.http_requests(build, atk)
    c = Counter(st for *_, st, _ in reqs)
    by_host = Counter(h for h, _, _, st, _ in reqs if st == 429)
    return {"attacker_requests_logged": len(reqs), "n429": c.get(429, 0), "share429": round(c.get(429, 0) / max(1, len(reqs)), 4),
            "by_host": dict(by_host.most_common(10)), "proxy": m["proxy"]["app"]}


def main(argv):
    out = argv[argv.index("--out") + 1] if "--out" in argv else os.path.join(ROOT, "exports", "p4", "round2", "429_table")
    res = {}
    for a in argv[1:]:
        if "=" not in a:
            continue
        v, b = a.split("=", 1)
        res[v] = dict(count(b), build=os.path.basename(b.rstrip("/\\")))
        res[v]["decision"] = "giu (hanh vi y het)" if res[v]["n429"] == 0 else "CHAY LAI (TASK 28)"
        print(v, res[v]["n429"], res[v]["attacker_requests_logged"], res[v]["decision"], flush=True)
    if os.path.exists(out + ".json"):
        old = json.load(open(out + ".json", encoding="utf-8"))
        old.update(res)
        res = old
    ST.write_json_atomic(out + ".json", res)
    L = ["# TASK 28 mục 2 — phản hồi 429 trong các run vòng 2 (attacker)", "",
         "| biến thể | proxy | request có log | 429 | tỷ lệ | quyết định | build |", "|---|---|---|---|---|---|---|"]
    for v in sorted(res):
        x = res[v]
        L.append(f"| {v} | {x['proxy']} | {x['attacker_requests_logged']} | {x['n429']} | {x['share429']} | {x['decision']} | {x['build']} |")
    ST.write_text_atomic(out + ".md", "\n".join(L) + "\n")


if __name__ == "__main__":
    main(sys.argv)
