"""KPI Chi phí: kiểm bổ sung cho supp32m, đủ các nhóm trường đề cương nêu (thời gian, số yêu cầu, cảnh báo theo luật và mức độ). OFFLINE.

Bổ sung cho scripts/supp32m_summary.py (đã kiểm CPU, RAM, CRS, byte, mã lỗi). Đọc luồng eve.json.zst từ gói log đã niêm, không giải nén ra đĩa.
Một lượt đạt khi: có wall_s > 0 và số yêu cầu; có eve.json; mọi cảnh báo quy cho máy tấn công có signature_id và severity;
tổng cảnh báo tính lại bằng đúng suricata_total trong supp32m_summary.json; có conn.log của Zeek.

    python scripts/kpi_cost_check.py --meta <gốc chứa <máy>/exports/p7/runs/...> --archive <thư mục gói>"""
import argparse
import glob
import io
import json
import os
import sys
import tarfile
from collections import Counter

import zstandard

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import p7_pilot_summary as PS  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

MACH = ("azure", "azure2", "azure3")


def alerts(fh):
    """(số cảnh báo theo sid|severity, số cảnh báo thiếu sid hoặc severity) của máy tấn công."""
    c, bad = Counter(), 0
    for ln in io.TextIOWrapper(zstandard.ZstdDecompressor().stream_reader(fh), encoding="utf-8", errors="replace"):
        try:
            q = json.loads(ln)
        except ValueError:
            continue
        if q.get("event_type") == "alert" and PS.RN.alert_role(q) == "attacker":
            al = q.get("alert") or {}
            if al.get("signature_id") is None or al.get("severity") is None:
                bad += 1
            c[f"{al.get('signature_id')}|{al.get('severity')}"] += 1
    return c, bad


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--meta", required=True)
    ap.add_argument("--archive", required=True)
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "kpi", "cost_supp32m"))
    a = ap.parse_args(argv)
    summ = json.load(open(os.path.join(ROOT, "exports", "p7", "supp32m_summary.json"), encoding="utf-8"))["runs"]
    rows, want = {}, {}
    for m in MACH:
        for f in glob.glob(os.path.join(a.meta, m, "exports", "p7", "runs", "*", "*_r3", "run.json")):
            d = os.path.dirname(f)
            k = f"{os.path.basename(os.path.dirname(d))}/{os.path.basename(d)[:-3]}"
            assert k in summ and k not in rows and summ[k]["machine"] == m, k
            run, pr = (json.load(open(os.path.join(d, n), encoding="utf-8")) for n in ("run.json", "policy_result.json"))
            rows[k] = {"machine": m, "time": (pr.get("wall_s") or 0) > 0, "requests": pr.get("spent") is not None,
                       "eve": False, "zeek": False, "by_rule": {}, "no_rule_or_sev": 0}
            want[(m, os.path.basename(run["build_dir"]))] = k
    for m in MACH:
        for p in sorted(glob.glob(os.path.join(a.archive, f"supp32cd_builds_{m}_*.tar.zst"))):
            hit = 0
            with open(p, "rb") as fh, tarfile.open(fileobj=zstandard.ZstdDecompressor().stream_reader(fh), mode="r|") as tf:
                for x in tf:
                    q = x.name.lstrip("./").split("/")
                    i = next((j for j, s in enumerate(q) if (m, s) in want), None)
                    if i is None:
                        continue
                    r, rel = rows[want[(m, q[i])]], "/".join(q[i + 1:])
                    if rel == "suricata/logs/eve.json.zst":
                        c, bad = alerts(tf.extractfile(x))
                        r.update(eve=True, by_rule=dict(c), no_rule_or_sev=bad)
                        hit += 1
                    elif rel == "zeek/logs/conn.log.zst":
                        r["zeek"] = True
            print(os.path.basename(p), hit, flush=True)
    sev, n_alert = Counter(), 0
    for k, r in rows.items():
        tot = sum(r["by_rule"].values())
        n_alert += tot
        for x, n in r["by_rule"].items():
            sev[x.split("|")[1]] += n
        r["total_matches"] = r["eve"] and tot == summ[k]["suricata_total"]
        r["old_fields"] = bool(summ[k]["complete"])
        r["complete"] = all((r["time"], r["requests"], r["eve"], r["zeek"], r["total_matches"], r["old_fields"], not r["no_rule_or_sev"]))
    n = len(summ)
    ok = sum(r["complete"] for r in rows.values())
    res = {"label": "bổ sung sau pilot", "n": n, "complete": ok, "pct": int(1000 * ok / n) / 10, "pass": ok / n >= 0.95,
           "machines": dict(Counter(r["machine"] for r in rows.values())), "n_alerts": n_alert, "by_severity": dict(sorted(sev.items())),
           "n_rules": len({x.split("|")[0] for r in rows.values() for x in r["by_rule"]}),
           "fields": {f: sum(bool(r[f]) for r in rows.values()) for f in ("time", "requests", "eve", "zeek", "total_matches", "old_fields")},
           "n_alerts_missing_rule_or_severity": sum(r["no_rule_or_sev"] for r in rows.values()),
           "missing": sorted(k for k in summ if k not in rows or not rows[k]["complete"]), "runs": rows}
    ST.write_json_atomic(a.out + ".json", res)
    print(json.dumps({k: v for k, v in res.items() if k != "runs"}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
