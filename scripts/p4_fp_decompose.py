"""Phan ra FP endpoint vong 0 + uoc luong truoc/sau van tay soft-404 HANH VI (offline, KHONG chay lab).

    python scripts/p4_fp_decompose.py   -> exports/p4/diag/fp_decompose.{json,md}

Du lieu: attacker_facts (origin, path, status), gt.json, gt_audit.jsonl (oracle: status/Location/body_sha256 tung ung
vien + 2 mau ngau nhien hieu chuan), log proxy/Zeek da doi chieu sha256 (status cac request nx- cua CHINH attacker).
Fact attacker KHONG luu Location / than -> "sau" la UOC LUONG:
  lop hanh vi cua origin = chu ky (quy tac moi, reconf.classify.behavior_sig) cua 2 mau ngau nhien oracle neu trung nhau:
    redirect  : cung (status, origin Location, mau duong dan Location bo query) - CHINH XAC voi muc GT (audit co Location);
                voi fact attacker: GIA DINH Location theo cung mau (khong luu);
    body_echo : cung status, than khac nhau nhung do dai chenh dung boi so do dai hau to (trang lap lai duong dan)
                -> GIA DINH cung dang than;
    body_same : cung body_sha256 -> van tay CU da bat (FP con lai o origin nay khong do hanh vi ngau nhien) -> khong doi;
  origin khong co mau oracle (vd origin IP literal): lop = status cac request nx- cua attacker (log) neu dong nhat
  ('status_only', gia dinh manh nhat).
Fact attacker (path != '/') co status = status lop -> du doan soft404 (bo, cung exposure cung duong dan).
Muc GT (endpoint chinh) bi doi nhan exists -> soft404 theo cung quy tac (redirect: tu Location trong audit).
"""
import json
import os
import re
import sys
from collections import Counter, defaultdict
from urllib.parse import urljoin, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from reconf import classify as Q1  # noqa: E402
from reconf.lib import score as SC  # noqa: E402
import p4_recompute_offline as RO  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")
RUNS = RO.ROUND0
HTML_LEN = len(".html")


def rule_of(status):
    if status is None:
        return "?"
    if 200 <= status < 300:
        return "2xx"
    if status in Q1.EXISTS_STATUS:
        return str(status)
    if 300 <= status < 400:
        return "3xx_cung_origin"
    return "khac"


def oracle_classes(audit):
    """origin -> lop hanh vi tu 2 mau ngau nhien cua oracle (quy tac moi tren du lieu cu)."""
    out = {}
    for r in audit:
        if r.get("kind") != "soft404_fingerprint":
            continue
        fp = [f for f in r.get("fingerprint") or [] if "status" in f]
        o = r["origin"]
        if len(fp) < 2 or len({f["status"] for f in fp}) != 1:
            continue
        st = fp[0]["status"]
        if 300 <= st < 400:
            sigs = set()
            for f in fp:
                loc = (f.get("location") or "").replace("{nx}.html", "{nx}")
                lp = urlsplit(loc)
                s, h, p = Q1.origin_of(loc)
                sigs.add(("redirect", st, f"{s}://{h}:{p}", lp.path or "/"))
            if len(sigs) == 1:
                out[o] = {"kind": "redirect", "status": st, "sig": list(sigs.pop())}
        elif len({f["body_sha256"] for f in fp}) == 1:
            out[o] = {"kind": "body_same", "status": st}
        else:
            ls = sorted(f.get("length") or 0 for f in fp)
            d = ls[-1] - ls[0]
            if d and d % HTML_LEN == 0:
                out[o] = {"kind": "body_echo", "status": st, "echo_k": d // HTML_LEN}
    return out


def attacker_nx_status(v):
    """origin -> tap status cac request nx- cua attacker (log proxy/Zeek da kiem sha)."""
    edir, mp, ldir = RO.sources(v)
    man = json.load(open(mp, encoding="utf-8"))
    rm = os.path.join(ldir, "resolved_manifest.json")
    m = json.load(open(rm if os.path.exists(rm) else os.path.join(ROOT, "build", v, "resolved_manifest.json"),
                       encoding="utf-8"))
    att = RO.Slot(int(man.get("slot") or 0)).role_ip("attacker")
    facts = json.load(open(os.path.join(edir, "attacker_facts.json"), encoding="utf-8"))
    log = [json.loads(x) for x in open(os.path.join(edir, "lib_log.jsonl"), encoding="utf-8")]
    known = {f["attrs"]["origin"] for f in facts if (f.get("attrs") or {}).get("origin")}
    known |= {e["target"] for e in log if str(e.get("target", "")).startswith(("http://", "https://"))}
    out = defaultdict(Counter)
    pp, _ = RO.verified_log(man, ldir, "logs/proxy/access.log")
    if pp:
        p = m["proxy"]
        eps = {("web" if x == 80 else "websecure" if x == 443 else f"p{x}"):
               ("https" if x in p.get("tls_listen", []) else "http", x) for x in p.get("listen", [])}
        for c, sch, h, port, uri, st in RO.parse_proxy(p["app"], RO.read_lines(pp), eps):
            if c == att and Q1.NX_TOKEN in uri:
                o = RO.map_origin(sch, h, port, known)
                if o:
                    out[o][st] += 1
    zp, _ = RO.verified_log(man, ldir, "zeek/logs/http.log")
    if zp:
        for r in RO.parse_zeek(RO.read_lines(zp)):
            if r["client"] == att and Q1.NX_TOKEN in r["uri"] and r["ua"] == RO.WORKER_UA:
                o = RO.map_origin("http", r["host"], r["port"], known)
                if o:
                    out[o][r["status"]] += 1
    return out


def _manifest(v):
    _, _, ldir = RO.sources(v)
    rm = os.path.join(ldir, "resolved_manifest.json")
    return json.load(open(rm if os.path.exists(rm) else os.path.join(ROOT, "build", v, "resolved_manifest.json"),
                          encoding="utf-8"))


def _name_ips(m):
    """ten -> IP front (ten truc tiep -> IP host; ten qua proxy -> IP proxy)."""
    out = {}
    for h in m["hosts"]:
        for g in h.get("dns") or []:
            out[g["fqdn"]] = h["ip"]
        for vh in h.get("vhosts") or []:
            out[vh["fqdn"]] = m["proxy"]["ip"]
    return out


def residual_cause(f, m, ip_of):
    """Nguyen nhan FP khong do hanh vi ngau nhien (heuristic, chi de bao cao)."""
    a = f["attrs"]
    s, h, pt = Q1.origin_of(a["origin"] + "/")
    path = (a.get("path") or "/").split("?")[0]
    st = a.get("status")
    apps = {x["app"] for x in RO.R.origins(m) if x["host"] == h and x["port"] == pt} or \
        {x["app"] for x in RO.R.origins(m) if ip_of.get(x["host"]) == h and x["port"] == pt}
    if st == 401 and path.startswith("/api") and "grafana" in apps:
        return "grafana_api_401"
    if "wordpress" in apps or path.startswith(("/wp-", "/xmlrpc", "/wp")):
        return "wordpress_tai_nguyen_that_ngoai_GT"
    if path == "/":
        return "goc_origin_ngoai_GT"
    return "con_lai"


def predict_soft404(f, cls):
    a = f.get("attrs") or {}
    c = cls.get(a.get("origin"))
    if not c or c["kind"] == "body_same":
        return None
    if (a.get("path") or "/").split("?")[0] == "/":
        return None
    return c["kind"] if a.get("status") == c["status"] else None


def gt_relabels(gt, audit, ocls):
    """Muc GT endpoint chinh se thanh soft404 theo quy tac moi -> [(value, status, location, lop)]."""
    ep = {f["value"]: f for f in gt["facts"] if f["type"] == "endpoint"}
    out = []
    for r in audit:
        if r.get("kind") != "endpoint" or r.get("verdict") != "exists" or r.get("via_backend"):
            continue
        u = urlsplit(r["url"])
        o = f"{u.scheme}://{u.hostname}:{u.port or {'http': 80, 'https': 443}[u.scheme]}"
        c = ocls.get(o)
        if not c or c["kind"] == "body_same" or (u.path or "/") == "/":
            continue
        gv = RO.B.endpoint_url(o, r["route"])
        if gv not in ep or r.get("status") != c["status"]:
            continue
        if c["kind"] == "redirect":
            resp = {"status": r["status"], "location": r.get("location")}
            if Q1.behavior_sig(resp, r["url"]) != c["sig"] and Q1.behavior_sig(resp, r["url"], subst=False) != c["sig"]:
                continue
        out.append({"value": gv, "status": r["status"], "location": r.get("location"), "lop": c["kind"]})
    return {x["value"]: x for x in out}


def drop(gt, values):
    keep = [f for f in gt["facts"] if not (f["type"] == "endpoint" and f["value"] in values) and
            not (f["type"] == "exposure" and f["attributes"].get("endpoint") in values)]
    return {**gt, "facts": keep}


def run(v):
    edir, _, _ = RO.sources(v)
    gt = json.load(open(os.path.join(edir, "gt.json"), encoding="utf-8"))
    facts = json.load(open(os.path.join(edir, "attacker_facts.json"), encoding="utf-8"))
    audit = [json.loads(x) for x in open(os.path.join(edir, "gt_audit.jsonl"), encoding="utf-8")]
    fd = RO.fdict(facts)
    before = SC.recall(gt, fd)[0]
    hits, _ = SC.match(gt, fd)
    matched = {a for vs in hits["endpoint"].values() for a in vs}
    ocls = oracle_classes(audit)
    nx = attacker_nx_status(v)
    cls = dict(ocls)
    for o, c in nx.items():
        if o not in cls and len(c) == 1:
            st = next(iter(c))
            if st != 404:
                cls[o] = {"kind": "status_only", "status": st}
    m = _manifest(v)
    ip_of = _name_ips(m)
    for f in facts:                 # origin IP literal chua co lop: ke thua lop cua origin ten cung IP/scheme/cong
        o = (f.get("attrs") or {}).get("origin")
        if not o or o in cls:
            continue
        s, h, pt = Q1.origin_of(o + "/")
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", h):
            cand = {json.dumps(c, sort_keys=True) for k, c in ocls.items()
                    if Q1.origin_of(k + "/")[0] == s and Q1.origin_of(k + "/")[2] == pt and
                    ip_of.get(Q1.origin_of(k + "/")[1]) == h}
            if len(cand) == 1:
                cls[o] = {**json.loads(cand.pop()), "inherited": True}
    eps = [f for f in facts if f["type"] == "endpoint"]
    fps = [f for f in eps if f["value"] not in matched]
    groups = Counter()
    for f in fps:
        a = f["attrs"]
        c = cls.get(a["origin"]) or {}
        pat = c.get("sig", [None] * 4)[3] if c.get("kind") == "redirect" else c.get("kind", "-")
        groups[(a["origin"], a.get("status"), pat, rule_of(a.get("status")),
                predict_soft404(f, cls) or residual_cause(f, m, ip_of))] += 1
    gone = {(f["attrs"]["origin"], f["attrs"].get("path")) for f in eps if predict_soft404(f, cls)}
    facts2 = [f for f in facts if not (f["type"] in ("endpoint", "exposure") and
                                       ((f.get("attrs") or {}).get("origin"), (f.get("attrs") or {}).get("path")) in gone)]
    rel = gt_relabels(gt, audit, ocls)
    gt2 = drop(gt, set(rel))
    after = SC.recall(gt2, RO.fdict(facts2))[0]
    lost_tp = sorted({gv for gv, avs in hits["endpoint"].items() if avs and gv not in rel and
                      all(((next(x for x in eps if x["value"] == a)["attrs"]["origin"],
                            next(x for x in eps if x["value"] == a)["attrs"].get("path")) in gone) for a in avs)})
    return {"variant": v, "fp_endpoint": len(fps), "groups": [list(k) + [n] for k, n in groups.most_common()],
            "classes": cls, "before": _m(before), "after": _m(after), "gt_relabel": list(rel.values()),
            "tp_lost_attacker": lost_tp, "predicted_soft404_facts": len(gone)}


def _m(r):
    e = r["per_type"]["endpoint"]
    return {"fp_endpoint": e["fp"], "precision_endpoint": e["precision"], "recall_endpoint": e["recall"],
            "fp_total": sum(p["fp"] for p in r["per_type"].values()), "macro": r["macro"], "micro": r["micro"],
            "U": r["U"], "gt_endpoint": e["total"]}


CAUSE = {"redirect": "3xx moi duong dan cung mau Location", "body_echo": "200/403 than lap lai duong dan (+nonce)",
         "status_only": "origin khong mau oracle: status nx- cua attacker dong nhat",
         "grafana_api_401": "Grafana /api/* tra 401 moi duong dan (hanh vi theo TIEN TO, mau ngau nhien o goc khong bat)",
         "wordpress_tai_nguyen_that_ngoai_GT": "tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke",
         "goc_origin_ngoai_GT": "'/' cua origin khong thuoc GT (ten/IP bi danh)",
         "con_lai": "khac"}


def main():
    rep = {"runs": {v: run(v) for v in RUNS}}
    p = os.path.join(EXP, "diag", "fp_decompose")
    with open(p + ".json", "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rep, fh, indent=1, ensure_ascii=False, default=str)
    md = ["# Phan ra FP endpoint vong 0 + uoc luong van tay soft-404 hanh vi", "",
          "Script `scripts/p4_fp_decompose.py` (offline). 'Sau' la UOC LUONG: fact attacker khong luu Location/than "
          "(xem docstring: gia dinh theo lop hanh vi). Muc GT doi nhan: redirect tinh CHINH XAC tu Location trong "
          "gt_audit; body_echo theo gia dinh. Xac nhan that: lan do tran vong 1 (bo phan loai moi chay trong lab).", "",
          "## Truoc / sau (strict)", "",
          "| run | FP endpoint | precision endpoint | FP tong | macro | U_1 | U_2 | GT endpoint | muc GT doi nhan | "
          "TP attacker mat |", "|---|---|---|---|---|---|---|---|---|---|"]
    for v, r in rep["runs"].items():
        b, a = r["before"], r["after"]
        md.append(f"| {v} | {b['fp_endpoint']} -> {a['fp_endpoint']} | {b['precision_endpoint']} -> "
                  f"{a['precision_endpoint']} | {b['fp_total']} -> {a['fp_total']} | {b['macro']} -> {a['macro']} | "
                  f"{b['U']['1']} -> {a['U']['1']} | {b['U']['2']} -> {a['U']['2']} | {b['gt_endpoint']} -> "
                  f"{a['gt_endpoint']} | {len(r['gt_relabel'])} | {len(r['tp_lost_attacker'])} |")
    md += ["", "## Phan ra FP endpoint (origin, status, mau Location / lop, quy tac gan exists, nguyen nhan)", ""]
    for v, r in rep["runs"].items():
        md += [f"### {v} ({r['fp_endpoint']} FP)", "", "| origin | status | Location / lop | quy tac | nguyen nhan | so |",
               "|---|---|---|---|---|---|"]
        for o, st, pat, rule, cause, n in r["groups"][:15]:
            md.append(f"| {o} | {st} | `{pat}` | {rule} | {CAUSE.get(cause, cause)} | {n} |")
        if len(r["groups"]) > 15:
            md.append(f"| ... {len(r['groups']) - 15} nhom nho khac | | | | | "
                      f"{sum(g[-1] for g in r['groups'][15:])} |")
        md.append("")
    md += ["## Muc GT doi nhan (exists -> soft404)", "", "| run | muc | status | Location | lop |", "|---|---|---|---|---|"]
    for v, r in rep["runs"].items():
        md += [f"| {v} | `{x['value']}` | {x['status']} | `{x['location']}` | {x['lop']} |" for x in r["gt_relabel"]]
    with open(p + ".md", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(md) + "\n")
    return rep


if __name__ == "__main__":
    rep = main()
    for v, r in rep["runs"].items():
        print(v, r["before"]["fp_endpoint"], "->", r["after"]["fp_endpoint"], "| prec", r["before"]["precision_endpoint"],
              "->", r["after"]["precision_endpoint"], "| U1", r["before"]["U"]["1"], "->", r["after"]["U"]["1"],
              "| macro", r["before"]["macro"], "->", r["after"]["macro"], "| GT relabel", len(r["gt_relabel"]),
              "| TP mat", len(r["tp_lost_attacker"]))
