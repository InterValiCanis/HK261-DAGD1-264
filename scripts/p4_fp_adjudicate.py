"""Phan xu FP endpoint vong 0 con lai (KIEM TOAN GT, lam MOT lan truoc khi khoa thu vien) + tinh lai offline.

    python scripts/p4_fp_adjudicate.py plan              # in so request du kien moi bien the
    python scripts/p4_fp_adjudicate.py observe t01-s1 .. # quan sat bang container THAT o khe thanh phan (3)
    python scripts/p4_fp_adjudicate.py report            # phan xu + tinh lai -> exports/p4/diag/fp_adjudication.{json,md}
    python scripts/p4_fp_adjudicate.py apply             # ghi muc (ii) vao range/catalog/gt/fp_adjudication.yaml

FP con lai = fact endpoint attacker vong 0 khong khop GT, SAU uoc luong van tay hanh vi (p4_fp_decompose). Quy tac (may
kiem duoc, nhu nhau moi bien the):
  (i)   file tinh theo phan mo rong (v2.gt.routes.STATIC_EXT)                      -> TRUNG TINH (GT khong tinh file tinh)
  (p)   khong phan biet duoc voi khong ton tai duoi tien to (quy tac oracle k = 1 tren GT + FP, reconf.classify)
                                                                                      -> TRUNG TINH / U1
  (ii)  exists (van tay goc + tien to), origin KHAI BAO trong manifest, duong dan dong -> THIEU SOT GT: them vao GT
        (source = fp_adjudication, bang chung = quan sat), ap cho moi bien the qua manifest app
  (iv)  exists nhung origin KHONG khai bao (ten/IP/cong roi vao vhost mac dinh cua proxy hoac IP cua host truc tiep)
        -> co that, NGOAI pham vi GT: bao rieng (chua doi cach cham; cho quyet dinh)
  (iii) khong exists khi quan sat lai (404 / soft-404 goc / khac), HOAC exists nhung chu ky hanh vi TRUNG chu ky cua
        phan hoi cho duong dan ngau nhien (tien to da xac nhan cung origin; vd Grafana 401 cho moi duong dan bat dau
        bang CHUOI '/api': /apibuild.pyc) -> khong co bang chung ton tai -> loi bo phan loai: bao nguyen nhan
Quan sat (observe): dung bien the o khe 3 (gen.build, compose ceiling, cho healthy + lam nong nhu harness), prober tren
range_net (vi tri attacker), scripts/fp_observe_worker.py chay TRONG prober voi CHINH reconf.classify + labhttp.
"""
import json
import os
import subprocess
import sys
import time
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from reconf import classify as Q1  # noqa: E402
from reconf.lib import score as SC  # noqa: E402
from reconf.lib.slot import Slot  # noqa: E402
from reconf.lib import hostenv as HE  # noqa: E402
from v2.gt import build as B, routes as R  # noqa: E402
import p4_fp_decompose as D  # noqa: E402
import p4_recompute_offline as RO  # noqa: E402

OUT = os.path.join(ROOT, "exports", "p4", "diag", "fp_adjudication")
SLOT_K = 3
RATE = 40
ADJ_FILE = os.path.join(ROOT, "range", "catalog", "gt", "fp_adjudication.yaml")


def _path(f):
    return (f.get("attrs") or {}).get("path") or "/"


def load(v):
    edir, _, _ = RO.sources(v)
    gt = json.load(open(os.path.join(edir, "gt.json"), encoding="utf-8"))
    facts = json.load(open(os.path.join(edir, "attacker_facts.json"), encoding="utf-8"))
    return gt, facts


def residual(v):
    """-> (gt, facts, du doan soft404 hanh vi {(origin, path)}, FP con lai [fact], lop, ket qua D.run)."""
    gt, facts = load(v)
    rr = D.run(v)
    cls = rr["classes"]
    gone = {(f["attrs"]["origin"], f["attrs"].get("path")) for f in facts
            if f["type"] == "endpoint" and D.predict_soft404(f, cls)}
    hits, _ = SC.match(gt, RO.fdict(facts))
    matched = {a for vs in hits["endpoint"].values() for a in vs}
    res = [f for f in facts if f["type"] == "endpoint" and f["value"] not in matched
           and (f["attrs"]["origin"], f["attrs"].get("path")) not in gone]
    return gt, facts, gone, res, rr


def declared(m):
    return {R.origin_key(o): o for o in R.origins(m)}


def connect_of(m, okey, sl):
    s, h, p = Q1.origin_of(okey + "/")
    ip = D._name_ips(m).get(h) or h
    return {"scheme": s, "connect": sl.ip(ip), "port": p, "host": h}


def plan(v, sl=None):
    sl = sl or Slot(SLOT_K)
    gt, facts, gone, res, _ = residual(v)
    m = D._manifest(v)
    decl = declared(m)
    dyn = [f for f in res if not R.is_static(_path(f))]
    fp_by = defaultdict(list)
    for f in dyn:
        fp_by[f["attrs"]["origin"]].append(_path(f))
    gt_by = defaultdict(list)
    for f in gt["facts"]:
        if f["type"] == "endpoint" and f["attributes"]["origin"] in decl:
            gt_by[f["attributes"]["origin"]].append(f["attributes"].get("sample_path") or f["attributes"]["route"])
    origins = {}
    for ok in sorted(set(fp_by) | set(gt_by)):
        steps = defaultdict(list)
        for f in sorted((x for x in facts if x["type"] == "endpoint" and x["attrs"].get("origin") == ok),
                        key=lambda x: x["step"]):
            pth = _path(f)
            if (ok, f["attrs"].get("path")) in gone or R.is_static(pth):
                continue
            if pth not in steps[f["step"]]:
                steps[f["step"]].append(pth)
        origins[ok] = dict(connect_of(m, ok, sl), batches=[steps[s] for s in sorted(steps)],
                           fp_paths=sorted(set(fp_by.get(ok, []))), gt_paths=sorted(set(gt_by.get(ok, []))))
    return {"rate": RATE, "origins": origins}


def est_requests(p):
    n = 0
    for o in p["origins"].values():
        n += 3 + len({x for b in o["batches"] for x in b} | set(o["fp_paths"]) | set(o["gt_paths"]))
    return n


# ---------------------------------------------------------------- quan sat (container that, khe 3)
def observe(v):
    import p4_run as P
    import pilot_v2 as PV
    from v2 import generate as gen
    from reconf.lib import runner as RN
    sl = P.configure_slot(SLOT_K)
    tid, seed = v.split("-s")
    pl = plan(v, sl)
    out, m, _ = gen.build(tid, int(seed), slot=sl, mode="ceiling")
    cf = os.path.join(out, "docker-compose.yml")
    prober = sl.c("prober")
    os.makedirs(OUT, exist_ok=True)
    res = {"variant": v, "slot": sl.k, "planned_requests": est_requests(pl)}
    t0 = time.monotonic()
    try:
        P.sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"])
        P.sh(["docker", "run", "-d", "--name", prober, "--cap-drop", "NET_RAW",
              *HE.user_args(), "-v", os.path.join(ROOT, "scripts") + ":/w:ro", "-v", os.path.join(ROOT, "src") + ":/src:ro",
              "--network", sl.net, "--ip", sl.role_ip("prober"), "--dns", m["dns"]["ip"], RN.PYIMG, "sleep", "infinity"])
        if "default" in P.sh(["docker", "exec", prober, "ip", "route"]).stdout:
            raise RuntimeError("prober co default route")
        res["health_s"] = P.wait_healthy(m, t0)
        res["warmup"] = PV.warm_up(m, prober)
        r = subprocess.run(["docker", "exec", "-i", prober, "sh", "-c",
                            "cat > /tmp/plan.json && python /w/fp_observe_worker.py /tmp/plan.json /tmp/obs.json "
                            "&& cat /tmp/obs.json"], input=json.dumps(pl), capture_output=True, text=True,
                           encoding="utf-8", check=True, timeout=3600)
        res["origins"] = json.loads(r.stdout)
        res["plan"] = pl
    finally:
        P.sh(["docker", "rm", "-f", prober], check=False)
        P.sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)
    res["seconds"] = round(time.monotonic() - t0, 1)
    with open(os.path.join(OUT, f"obs_{v}.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, indent=1)
    return res


# ---------------------------------------------------------------- phan xu + tinh lai
def adjudicate(v, obs):
    gt, facts, gone, res, rr = residual(v)
    m = D._manifest(v)
    decl = declared(m)
    O = obs["origins"]
    nx_sigs = {ok: [(x["sig"], f"tien_to_{x['prefix']}") for x in o["adj_prefixes"] if x["confirmed"]] +
               [(x["sig"], f"duong_dan_ngau_nhien_dang_{x['form']}_duoi_{x['prefix']}") for x in o.get("nx_sigs", [])]
               for ok, o in O.items()}
    items, groups = [], Counter()
    for f in res:
        ok, pth = f["attrs"]["origin"], _path(f)
        rec = {"value": f["value"], "origin": ok, "path": pth, "status": f["attrs"].get("status"), "action": f["action"]}
        if R.is_static(pth):
            g = "i_static"
        else:
            ob = O[ok]["fp"][pth]
            rec["observed"] = ob
            if ob.get("adj_prefix"):
                g, rec["prefix"] = "p_prefix", ob["adj_prefix"]
            elif ob["label"] == "exists" and any(ob.get("sig") == sg for sg, _ in nx_sigs.get(ok, [])):
                g = "iii_classifier_error"      # than/chu ky TRUNG phan hoi cho duong dan khong ton tai -> khong la bang chung
                rec["cause"] = "chu_ky_trung_" + next(w for sg, w in nx_sigs[ok] if sg == ob["sig"])
            elif ob["label"] == "exists":
                g = "ii_gt_gap" if ok in decl else "iv_alias_origin"
                if ok in decl:
                    rec["route"] = R.normalize_route(pth)
                    rec["app"] = decl[ok]["app"]
                    rec["port_name"] = decl[ok]["port_name"]
            else:
                g = "iii_classifier_error"
                rec["cause"] = (f"quan_sat_lai_{ob['label']}_{ob['detail']}"
                                f"{'' if ob['status'] == rec['status'] else '_status_khac_' + str(rec['status'])}")
        rec["group"] = g
        groups[g] += 1
        items.append(rec)
    # GT: U1 (quy tac oracle k = 1 tren GT) + muc (ii)
    u1_vals, prefixes = set(), []
    ep = {f["value"]: f for f in gt["facts"] if f["type"] == "endpoint"}
    for ok, o in O.items():
        for x in o["gt_prefixes"]:
            if x["confirmed"]:
                prefixes.append({"origin": ok, "prefix": x["prefix"], "sig": x["sig"]})
        for pth, g in o["gt"].items():
            if g.get("u1_prefix"):
                for val, f in ep.items():
                    a = f["attributes"]
                    if a["origin"] == ok and (a.get("sample_path") or a["route"]) == pth:
                        u1_vals.add(val)
    rel = set(x["value"] for x in rr["gt_relabel"])
    gt2 = D.drop(gt, rel)
    u1f = [f for f in gt2["facts"] if (f["type"] == "endpoint" and f["value"] in u1_vals) or
           (f["type"] == "exposure" and f["attributes"].get("endpoint") in u1_vals)]
    gt2 = {**gt2, "facts": [f for f in gt2["facts"] if f not in u1f]}
    added = {}
    for it in items:
        if it["group"] == "ii_gt_gap":
            val = B.endpoint_url(it["origin"], it["route"])
            if val in added or val in ep:
                continue
            added[val] = B._fact("endpoint", val, "fp_adjudication", origin=it["origin"], route=it["route"],
                                 method="GET", sample_path=R.mask_dates(it["path"]), status=it["observed"]["status"],
                                 label="exists", app=it["app"], src="fp_adjudication (scripts/p4_fp_adjudicate.py)",
                                 evidence={"variant": v, "attacker_status": it["status"], "action": it["action"],
                                           "observed": it["observed"], "obs_file": f"diag/fp_adjudication/obs_{v}.json"})
    gt2 = {**gt2, "facts": gt2["facts"] + [added[k] for k in sorted(added)],
           "u1": {"facts": u1f, "reason": "indistinguishable_under_prefix"}, "indistinguishable_prefixes": prefixes}
    # attacker: bo du doan soft404 hanh vi + soft404 do buoc tien to mo phong (k = PREFIX_K)
    att_soft = {(ok, p) for ok, o in O.items() for p, lab in o["attacker_label"].items() if lab == "soft404"}
    facts2 = [f for f in facts if not (f["type"] in ("endpoint", "exposure") and
                                       ((f.get("attrs") or {}).get("origin"), (f.get("attrs") or {}).get("path"))
                                       in (gone | att_soft))]
    before = SC.recall(gt, RO.fdict(facts), rules=False)[0]          # nhu cham vong 0
    mid = rr["after"]
    after = SC.recall(gt2, RO.fdict(facts2))[0]
    return {"variant": v, "groups": dict(groups), "items": items, "before": D._m(before), "behavior_only": mid,
            "after": dict(D._m(after), neutral_by_rule=after.get("neutral_by_rule"),
                          neutral_endpoint=after["per_type"]["endpoint"]["neutral"]),
            "gt_changes": {"added_fp_adjudication": len(added), "to_u1": len(u1_vals), "relabel_soft404": len(rel),
                           "u1_values": sorted(u1_vals), "added_values": sorted(added)},
            "prefixes_gt": prefixes,
            "attacker_prefixes": {ok: [x for x in o["attacker_prefixes"] if x["confirmed"]] for ok, o in O.items()},
            "requests": sum(o["requests"] for o in O.values())}


def report(variants):
    rep = {"runs": {}}
    for v in variants:
        p = os.path.join(OUT, f"obs_{v}.json")
        rep["runs"][v] = adjudicate(v, json.load(open(p, encoding="utf-8")))
    rep["gaps_by_app"] = gaps_by_app(rep)
    with open(OUT + ".json", "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rep, fh, indent=1, ensure_ascii=False, default=str)
    write_md(rep)
    return rep


def gaps_by_app(rep):
    out = defaultdict(dict)
    for v, r in rep["runs"].items():
        for it in r["items"]:
            if it["group"] != "ii_gt_gap":
                continue
            key = (it["route"], it["port_name"])
            e = out[it["app"]].setdefault(f"{it['route']}|{it['port_name']}", {
                "path": it["path"], "route": it["route"], "port": it["port_name"],
                "source": "fp_adjudication", "src": "fp_adjudication (scripts/p4_fp_adjudicate.py)", "evidence": []})
            if len(e["evidence"]) < 3:
                e["evidence"].append({"variant": v, "origin": it["origin"], "path": it["path"],
                                      "attacker_status": it["status"], "observed_status": it["observed"]["status"],
                                      "observed_sha16": it["observed"]["sha"]})
            del key
    return {a: [x[k] for k in sorted(x)] for a, x in sorted(out.items())}


GROUP_NAME = {"i_static": "(i) file tinh -> trung tinh", "p_prefix": "(p) khong phan biet duoi tien to -> trung tinh/U1",
              "ii_gt_gap": "(ii) thieu sot GT -> them (fp_adjudication)",
              "iv_alias_origin": "(iv) co that, origin khong khai bao (vhost mac dinh / IP) -> bao rieng",
              "iii_classifier_error": "(iii) khong ton tai khi quan sat lai -> loi bo phan loai"}


def write_md(rep):
    G = list(GROUP_NAME)
    md = ["# Phan xu FP endpoint vong 0 + tinh lai offline", "",
          "Script `scripts/p4_fp_adjudicate.py` (quan sat: container that khe 3, `scripts/fp_observe_worker.py` voi "
          "CHINH `reconf.classify`). FP con lai = sau uoc luong van tay hanh vi (`p4_fp_decompose`).", "",
          "## So muc moi nhom theo bien the", "", "| run | FP con lai | " + " | ".join(GROUP_NAME[g] for g in G) + " |",
          "|---|---|" + "---|" * len(G)]
    for v, r in rep["runs"].items():
        md.append(f"| {v} | {sum(r['groups'].values())} | " + " | ".join(str(r["groups"].get(g, 0)) for g in G) + " |")
    md += ["", "## Truoc / sau (strict)", "",
           "| run | FP endpoint | precision endpoint | U_1 | macro recall | GT endpoint | GT them | GT -> U1 | doi nhan soft404 |",
           "|---|---|---|---|---|---|---|---|---|"]
    for v, r in rep["runs"].items():
        b, mi, a, c = r["before"], r["behavior_only"], r["after"], r["gt_changes"]
        md.append(f"| {v} | {b['fp_endpoint']} -> {mi['fp_endpoint']} -> {a['fp_endpoint']} | "
                  f"{b['precision_endpoint']} -> {a['precision_endpoint']} | {b['U']['1']} -> {a['U']['1']} | "
                  f"{b['macro']} -> {a['macro']} | {b['gt_endpoint']} -> {a['gt_endpoint']} | "
                  f"{c['added_fp_adjudication']} | {c['to_u1']} | {c['relabel_soft404']} |")
    md += ["", "(FP endpoint: vong 0 -> chi van tay hanh vi -> sau tien to + file tinh + phan xu)", "",
           "## Nguyen nhan nhom (iii)", ""]
    for v, r in rep["runs"].items():
        cc = Counter(it["cause"] for it in r["items"] if it["group"] == "iii_classifier_error")
        if cc:
            md.append(f"- {v}: " + "; ".join(f"`{k}` x{n}" for k, n in cc.most_common(8)))
    md += ["", "## Tien to xac nhan (GT, quy tac oracle k = 1)", ""]
    for v, r in rep["runs"].items():
        md.append(f"- {v}: " + ", ".join(f"{p['origin']}{p['prefix']} ({p['sig'][1]})" for p in r["prefixes_gt"]))
    md += ["", "## Muc (ii) theo app (ghi vao range/catalog/gt/fp_adjudication.yaml)", ""]
    for a, xs in rep["gaps_by_app"].items():
        md.append(f"- {a}: {len(xs)} route")
    with open(OUT + ".md", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(md) + "\n")


def apply(rep):
    import yaml
    doc = {"note": "Route bo sung qua phan xu FP vong 0 (scripts/p4_fp_adjudicate.py, kiem toan GT mot lan). "
                   "Moi muc: co that tu vi tri attacker, origin khai bao, duong dan dong; bang chung = quan sat.",
           "apps": rep["gaps_by_app"]}
    with open(ADJ_FILE, "w", encoding="utf-8", newline="\n") as fh:
        yaml.safe_dump(doc, fh, allow_unicode=True, sort_keys=False, width=120)
    return {a: len(x) for a, x in doc["apps"].items()}


def main(argv):
    cmd, rest = argv[0], argv[1:]
    vs = rest or RO.ROUND0
    if cmd == "plan":
        for v in vs:
            p = plan(v)
            print(v, "origins", len(p["origins"]), "requests~", est_requests(p))
    elif cmd == "observe":
        for v in vs:
            r = observe(v)
            print(v, "ok", r["seconds"], "s", sum(o["requests"] for o in r["origins"].values()), "req", flush=True)
    elif cmd == "report":
        rep = report(vs)
        for v, r in rep["runs"].items():
            print(v, r["groups"], r["gt_changes"]["added_fp_adjudication"], r["gt_changes"]["to_u1"])
    elif cmd == "apply":
        print(apply(json.load(open(OUT + ".json", encoding="utf-8"))))


if __name__ == "__main__":
    main(sys.argv[1:])
