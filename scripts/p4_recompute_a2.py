"""Tinh lai OFFLINE vong 0 theo phuong an A' (GT doc lap voi cong cu duoc cham). KHONG chay lab: dung quan sat container
that da co (exports/p4/diag/fp_adjudication/obs_<v>.json, scripts/p4_fp_adjudicate.py observe).

    python scripts/p4_recompute_a2.py      -> exports/p4/diag/recompute_a2.{json,md}

Ba GT tren cung fact attacker vong 0:
  GT0   : gt.json vong 0 nhu luc chay (quy tac trung tinh tat) - moc "truoc";
  d970  : so do da bao o d970cb2 (GT + 1464 muc rut tu FP) - doc tu exports/p4/diag/fp_adjudication.json (khong tinh lai);
  A'    : GT vong 0 + U1/tien to (quy tac oracle k = 1) + bang dinh tuyen (gt["routing"]) + diem vao PHP nhom (a) tu
          liet ke co dac quyen (range/catalog/gt/privileged_php.yaml). KHONG chep muc nao tu FP vao GT.
          Muc (ii) co that, origin khai bao, KHONG thuoc nguon dac quyen nao -> verified_unlisted (trung tinh).
          Muc (iv) -> alias_origin neu bang dinh tuyen chung minh cung backend (bo cham, origin_rule), con lai FP.
  Diem vao PHP chua duoc oracle xac minh (can lab) -> bao HAI CAN:
    A'_tren : chi them diem vao attacker da thay VA quan sat lai la exists (gia dinh phan con lai khong ton tai);
    A'_duoi : them MOI diem vao tren moi origin khai bao cua app PHP (gia dinh tat ca ton tai -> phan attacker chua thay
              la truot). Tran that nam giua; so chinh xac co o lan oracle cua hieu chuan.
"""
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from reconf.lib import score as SC  # noqa: E402
from v2.gt import build as B, routes as R  # noqa: E402
import p4_fp_adjudicate as P  # noqa: E402

OUT = os.path.join(ROOT, "exports", "p4", "diag", "recompute_a2")
PHP = ("wordpress", "phpmyadmin", "adminer")


def _priv_by_origin(m):
    out = {}
    for o in R.origins(m):
        if o["app"] in PHP and o["port_name"] == R.PRIMARY_PORT.get(o["app"], "http"):
            out[R.origin_key(o)] = {R.normalize_route(e["path"]): e for e in R.load_privileged_entries(o["app"])}
    return out


def _ep_fact(origin, route, path, app, status, why):
    return B._fact("endpoint", B.endpoint_url(origin, route), "privileged_fs", origin=origin, route=route, method="GET",
                   sample_path=path, status=status, label="exists", app=app, src=f"privileged_php.yaml ({why})")


def run(v, d970):
    obs = json.load(open(os.path.join(P.OUT, f"obs_{v}.json"), encoding="utf-8"))
    adj = P.adjudicate(v, obs)                              # nhom + U1 + tien to (khong dung phan "them GT")
    gt, facts, gone, res, rr = P.residual(v)
    m = P.D._manifest(v)
    rel = set(x["value"] for x in rr["gt_relabel"])
    gt2 = P.D.drop(gt, rel)
    u1v = set(adj["gt_changes"]["u1_values"])
    u1f = [f for f in gt2["facts"] if (f["type"] == "endpoint" and f["value"] in u1v) or
           (f["type"] == "exposure" and f["attributes"].get("endpoint") in u1v)]
    gt2 = {**gt2, "facts": [f for f in gt2["facts"] if f not in u1f], "u1": {"facts": u1f},
           "indistinguishable_prefixes": adj["prefixes_gt"], "routing": R.routing_table(m)}
    have = {f["value"] for f in gt2["facts"] if f["type"] == "endpoint"}
    priv = _priv_by_origin(m)
    hi, verified, groups = {}, set(), Counter()
    for it in adj["items"]:
        g = it["group"]
        if g == "ii_gt_gap":
            e = priv.get(it["origin"], {}).get(it["route"])
            if e:
                val = B.endpoint_url(it["origin"], it["route"])
                if val not in have:
                    hi[val] = _ep_fact(it["origin"], it["route"], it["path"], it["app"], it["observed"]["status"], e["why"])
                g = "ii_privileged_fs"
            else:
                verified.add((it["origin"], it["path"]))
                g = "ii_verified_unlisted"
        elif g == "iv_alias_origin":
            g = "iv_alias_proven" if R.alias_of(gt2["routing"], it["origin"]) else "iv_alias_unproven"
        groups[g] += 1
    lo = dict(hi)
    for ok, ents in priv.items():
        for route, e in ents.items():
            val = B.endpoint_url(ok, route)
            if val not in have and val not in lo:
                lo[val] = _ep_fact(ok, route, e["path"], m and next(o["app"] for o in R.origins(m) if R.origin_key(o) == ok),
                                   None, e["why"])
    gt_hi = {**gt2, "facts": gt2["facts"] + [hi[k] for k in sorted(hi)]}
    gt_lo = {**gt2, "facts": gt2["facts"] + [lo[k] for k in sorted(lo)]}
    att_soft = {(ok, p) for ok, o in obs["origins"].items() for p, lab in o["attacker_label"].items() if lab == "soft404"}
    facts2 = [f for f in facts if not (f["type"] in ("endpoint", "exposure") and
                                       ((f.get("attrs") or {}).get("origin"), (f.get("attrs") or {}).get("path"))
                                       in (gone | att_soft))]
    fd = P.RO.fdict(facts2)
    before = P.D._m(SC.recall(gt, P.RO.fdict(facts), rules=False)[0])
    r_hi = SC.recall(gt_hi, fd, verified=verified)[0]
    r_lo = SC.recall(gt_lo, fd, verified=verified)[0]

    def pack(r):
        x = P.D._m(r)
        x["neutral_by_rule"] = r.get("neutral_by_rule")
        return x
    return {"variant": v, "groups": dict(groups), "before": before, "d970": d970.get(v),
            "A2_upper": pack(r_hi), "A2_lower": pack(r_lo), "verified_unlisted": sorted(map(list, verified)),
            "priv_added_upper": len(hi), "priv_added_lower": len(lo), "u1": len(u1v),
            "iii_left": groups.get("iii_classifier_error", 0)}


def main(variants=None):
    old = {}
    p = P.OUT + ".json"
    if os.path.exists(p):
        old = {v: r["after"] for v, r in json.load(open(p, encoding="utf-8"))["runs"].items()}
    rep = {"runs": {v: run(v, old) for v in (variants or P.RO.ROUND0)}}
    tmp = OUT + ".json.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rep, fh, indent=1, ensure_ascii=False, default=str)
    os.replace(tmp, OUT + ".json")
    md = ["# Tinh lai offline vong 0 theo A' (GT doc lap voi cong cu)", "", __doc__.split("\n\n", 2)[2].strip(), "",
          "| run | macro: GT0 -> d970 -> A' (duoi..tren) | GT endpoint A' (duoi..tren) | FP endpoint GT0 -> A' | "
          "precision ep A' | U1 A' (tren) | verified_unlisted | alias (cham) | (iii) con |", "|---|---|---|---|---|---|---|---|---|"]
    for v, r in rep["runs"].items():
        b, d, hi, lo = r["before"], r["d970"] or {}, r["A2_upper"], r["A2_lower"]
        md.append(f"| {v} | {b['macro']} -> {d.get('macro', '-')} -> {lo['macro']}..{hi['macro']} | "
                  f"{lo['gt_endpoint']}..{hi['gt_endpoint']} | {b['fp_endpoint']} -> {hi['fp_endpoint']} | "
                  f"{hi['precision_endpoint']} | {hi['U']['1']} | {len(r['verified_unlisted'])} | "
                  f"{(hi['neutral_by_rule'] or {}).get('endpoint:alias_origin', 0)} | {r['iii_left']} |")
    md += ["", "## Nhom FP theo bien the", ""]
    for v, r in rep["runs"].items():
        md.append(f"- {v}: " + ", ".join(f"`{k}` {n}" for k, n in sorted(r["groups"].items())))
    with open(OUT + ".md", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(md) + "\n")
    return rep


if __name__ == "__main__":
    for v, r in main(sys.argv[1:] or None)["runs"].items():
        print(v, r["before"]["macro"], (r["d970"] or {}).get("macro"), r["A2_lower"]["macro"], r["A2_upper"]["macro"],
              r["groups"])
