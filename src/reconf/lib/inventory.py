"""Hach toan MOI run da khoi dong (P8): exports/p4/run_inventory.jsonl, append-only.

    {"event": "start", "run_id", "policy", "topology", "variant", "at", ...}   ghi TRUOC khi dung lab
    {"event": "end",   "run_id", "status", "at", ...}                           ghi khi run ket thuc (moi trang thai)

Run co "start" ma khong co "end" (tien trinh chet, OOM may chu, Ctrl-C) = "aborted". Moi trang thai khac "ok"
(invalid_cost / invalid_rate / invalid_m4 / error / DUNG... / aborted / superseded) la run BI LOAI.
Ti le loai theo (chinh sach, topology) > 5 % -> co canh bao.
"""
import csv
import json
import os
import time
from collections import defaultdict

WARN_RATE = 0.05


def _append(path, rec):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def new_run_id(variant):
    return f"{variant}@{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}"


def start(path, run_id, policy, topology, variant, **kw):
    _append(path, {"event": "start", "run_id": run_id, "policy": policy, "topology": topology, "variant": variant,
                   "at": time.strftime("%Y-%m-%dT%H:%M:%S"), **kw})


def end(path, run_id, status, **kw):
    _append(path, {"event": "end", "run_id": run_id, "status": status or "error",
                   "at": time.strftime("%Y-%m-%dT%H:%M:%S"), **kw})


def load(path):
    runs = {}
    if not os.path.exists(path):
        return runs
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.strip()
            if not ln:
                continue
            r = json.loads(ln)
            if r["event"] == "start":
                runs[r["run_id"]] = dict(r, status="aborted")
            elif r["event"] == "end" and r["run_id"] in runs:
                runs[r["run_id"]].update({k: v for k, v in r.items() if k not in ("event", "at")}, ended=r["at"])
    return runs


def summarize(path, warn=WARN_RATE):
    """-> [{policy, topology, started, ok, discarded, discard_rate, by_status, warn}] sap xep."""
    g = defaultdict(lambda: defaultdict(int))
    for r in load(path).values():
        g[(r["policy"], r["topology"])][r["status"]] += 1
    rows = []
    for (p, t), c in sorted(g.items()):
        n = sum(c.values())
        bad = n - c.get("ok", 0)
        rate = bad / n if n else 0.0
        rows.append({"policy": p, "topology": t, "started": n, "ok": c.get("ok", 0), "discarded": bad,
                     "discard_rate": round(rate, 4), "by_status": dict(sorted(c.items())), "warn": rate > warn})
    return rows


def write_csv(rows, out):
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["policy", "topology", "started", "ok", "discarded", "discard_rate", "by_status", "warn"])
        for r in rows:
            w.writerow([r["policy"], r["topology"], r["started"], r["ok"], r["discarded"], r["discard_rate"],
                        json.dumps(r["by_status"], sort_keys=True), "CANH_BAO" if r["warn"] else ""])


def policy_of(r):
    return "library_fixed" if r.get("library") or r.get("lib") else "gt_oracle"


def backfill_p4(path, exp):
    """Nap nguoc cac run P4 DA GHI NHAN truoc khi co so nay (variants.json, variants_failed.json, reruns.json).
    archive/ KHONG nap: ban luu tru la ban sao cua run da co trong variants.json (dem trung).
    Run cu bi ghi de trong variants.json truoc P8 KHONG khoi phuc duoc -> ghi chu trong bao cao."""
    have = set(load(path))
    for name in ("variants.json", "variants_failed.json", "reruns.json"):
        p = os.path.join(exp, name)
        if not os.path.exists(p):
            continue
        for i, r in enumerate(json.load(open(p, encoding="utf-8"))):
            v = f"{r['template']}-s{r['seed']}"
            rid = f"backfill:{name}:{i}:{v}"
            if rid in have:
                continue
            start(path, rid, policy_of(r), r["template"], v, source="backfill", mode=r.get("mode"))
            end(path, rid, r.get("status"), source="backfill", failed_at=r.get("failed_at"))
