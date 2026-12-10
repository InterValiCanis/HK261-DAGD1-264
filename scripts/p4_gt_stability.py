"""Xac nhan lam nong truoc oracle (1 lan chay lab): lap GT t01-s1 HAI lan (moi lan dung/ha lab rieng, cach nhau
--gap giay) tren khe rieng (mac dinh 1: build/t01-s1@s1, KHONG dung du lieu vong 0), che do ceiling (khong Suricata).

    python scripts/p4_gt_stability.py [--gap 180] [--slot 1]
    -> exports/p4/diag/gt_stability_t01-s1/{run1,run2}/ + result.json

Dat: gt.json (facts + waf_protected + counts, bo truong "oracle" chua thoi diem) giong het giua 2 lan, va ca 2 deu
co endpoint /support/logs/access.log.{date} (sau renormalize)."""
import json, os, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import p4_run as P  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

DIAG = os.path.join(ROOT, "exports", "p4", "diag", "gt_stability_t01-s1")
DATED = "/support/logs/access.log.{date}"


def stable_view(gt):
    """Phan cua GT phai on dinh (bo khoi 'oracle' co thoi diem/so request)."""
    facts = sorted(json.dumps(f, sort_keys=True) for f in gt["facts"])
    return {"counts": gt["counts"], "facts": facts, "waf_protected": gt.get("waf_protected")}


def has_dated(gt):
    return any(f["type"] == "endpoint" and f["attributes"].get("route") == DATED for f in gt["facts"])


def compare(g1, g2):
    a, b = stable_view(g1), stable_view(g2)
    s1, s2 = set(a["facts"]), set(b["facts"])
    return {"identical": a == b, "only_run1": sorted(s1 - s2)[:50], "only_run2": sorted(s2 - s1)[:50],
            "counts": [a["counts"], b["counts"]], "dated_log": [has_dated(g1), has_dated(g2)]}


def main(argv):
    gap = int(P._opt(argv, "--gap", "180"))
    slot = int(P._opt(argv, "--slot", "1"))
    P.configure_slot(slot)
    runs = []
    for i in (1, 2):
        P.EXP = os.path.join(DIAG, f"run{i}")
        os.makedirs(P.EXP, exist_ok=True)
        r = P.one("t01", 1, lib=False, mode="ceiling")
        runs.append(r)
        ST.write_json_atomic(os.path.join(DIAG, f"run{i}.json"), r)
        if r.get("status") != "ok":
            print(f"run{i} status={r.get('status')}\n{r.get('error', '')}")
            return 2
        if i == 1:
            time.sleep(gap)
    g = [json.load(open(os.path.join(ROOT, r["export_dir"], "gt.json"), encoding="utf-8")) for r in runs]
    res = compare(*g)
    res.update(gap_s=gap, slot=slot, warmup=[r.get("warmup", {}).get("ready") for r in runs],
               ok=res["identical"] and all(res["dated_log"]))
    ST.write_json_atomic(os.path.join(DIAG, "result.json"), res)
    print(json.dumps({k: res[k] for k in ("ok", "identical", "dated_log", "counts", "warmup")}, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
