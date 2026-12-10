"""Kiem lai Q6 offline cho bien the proxy Caddy da chay truoc ban sua collect_records: route bi bo lo co dong Zeek
(client oracle 10.10.250.6 -> IP proxy, cong that) khop origin + route chuan hoa -> tinh la cham. Chi THEM, khong bot.
    python scripts/p4_q6_recheck.py t03:1 t03:2 [--dry-run]"""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from v2 import coverage as COV  # noqa: E402
from v2.coverage import normalize_route, pattern_regex  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402
from reconf.lib.slot import Slot, slot_of  # noqa: E402

ORACLE_IP = Slot(0).role_ip("oracle")     # run o khe k: lay theo slot_of(manifest)


def _write(path, obj):
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=1, default=list)
    os.replace(path + ".tmp", path)


def recheck(tid, seed, dry=False):
    b = os.path.join(ROOT, "build", f"{tid}-s{seed}")
    e = os.path.join(ROOT, "exports", "p4", f"{tid}-s{seed}")
    m = json.load(open(os.path.join(b, "resolved_manifest.json"), encoding="utf-8"))
    if m["proxy"]["app"] != "caddy":
        return None
    cpath = os.path.join(e, "coverage_oracle.json")
    cov = json.load(open(cpath, encoding="utf-8"))
    lines = ST.read_lines(os.path.join(b, "zeek", "logs", "http.log"))      # .zst neu da ap chinh sach luu tru
    hdr = [ln for ln in lines if ln.startswith("#")]
    fields = next(ln for ln in hdr if ln.startswith("#fields")).split("\t")[1:]
    ix = fields.index("id.orig_h")
    body = [ln for ln in lines if not ln.startswith("#") and ln.split("\t")[ix] == slot_of(m).role_ip("oracle")]
    origins = [o for o in {x["origin"] for x in cov["missed"]}]
    touched = COV.touched_set(COV.parse_zeek_http(hdr + body, only_resp={m["proxy"]["ip"]}), origins)
    got = {}
    for meth, o, r in touched:
        if meth == "GET":
            got.setdefault(o, set()).add(r)
    still, fixed = [], []
    for x in cov["missed"]:
        rx = pattern_regex(x["route"])
        (fixed if any(rx.match(r) for r in got.get(x["origin"], ())) else still).append(x)
    cov.setdefault("recheck", {})["zeek_proxy_caddy"] = {"recovered": len(fixed),
                                                         "note": "log Caddy khong co cong listener; Zeek id.resp_p"}
    cov["covered"] += len(fixed)
    cov["ratio"] = round(cov["covered"] / cov["total"], 4)
    cov["missed"] = still
    if dry:
        return {k: cov[k] for k in ("covered", "total", "ratio")}, len(fixed), [(x["origin"], x["route"]) for x in still]
    _write(cpath, cov)
    vp = os.path.join(ROOT, "exports", "p4", "variants.json")
    vs = json.load(open(vp, encoding="utf-8"))
    for v in vs:
        if (v["template"], v["seed"]) == (tid, seed):
            v["coverage_oracle"] = {k: cov[k] for k in ("covered", "total", "ratio")}
            v["coverage_missed"] = still
            v["coverage_recheck"] = cov["recheck"]
    _write(vp, vs)
    return {k: cov[k] for k in ("covered", "total", "ratio")}, len(fixed), [(x["origin"], x["route"]) for x in still]


if __name__ == "__main__":
    dry = "--dry-run" in sys.argv
    for a in [x for x in sys.argv[1:] if not x.startswith("--")]:
        t, s = a.split(":")
        print(a, recheck(t, int(s), dry=dry))
