"""Kiem Nuclei toi mot app (P4: Grafana 180 MB -> 2,42 GB khi chay Nuclei, t01-s1).

    python scripts/p4_nuclei_audit.py t01-s1 v2_metrics

1) Allowlist thuc te da mount (D:/lab-cache/nuclei-allow/{tech,exposure}): moi file severity=info, tag tech|exposure,
   khong tag cam, KHONG CVE (tag cve / id CVE- / classification.cve-id), sha256 khop nuclei_allowlist.json.
2) Request attacker -> container (Zeek http.log cua run, app truy cap truc tiep), trong cua so cac action nuclei_*,
   ghep voi template (method + path khai bao, bien {{...}} -> wildcard) -> template id, tag, severity.
Ket qua: exports/p4/diag/nuclei_audit_<v>_<container>.json (+ danh sach request theo template de phat lai).
"""
import glob, hashlib, json, os, re, sys
from collections import Counter, defaultdict

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.lib import resources as RS, storage as ST  # noqa: E402
from reconf.lib.slot import slot_of  # noqa: E402

FORBID = RS.FORBIDDEN_TAGS


def tags_of(info):
    t = info.get("tags") or []
    t = t.split(",") if isinstance(t, str) else t
    return {x.strip().lower() for x in t if x}


def _rx(path):
    """Path khai bao -> regex (bien {{...}} -> .*)."""
    path = re.sub(r"^\{\{(BaseURL|RootURL)\}\}", "", path) or "/"
    parts = re.split(r"\{\{[^}]*\}\}", path)
    return "^" + ".*".join(re.escape(p) for p in parts) + "$"


def template_requests(doc):
    out = []
    for blk in doc.get("http") or doc.get("requests") or []:
        for p in blk.get("path") or []:
            out.append(((blk.get("method") or "GET").upper(), _rx(str(p))))
        for raw in blk.get("raw") or []:
            first = str(raw).strip().splitlines()[0].split()
            if len(first) >= 2:
                out.append((first[0].upper(), _rx(first[1])))
    return out


def audit_allowlist():
    al = json.load(open(os.path.join(ROOT, "exports", "p4", "nuclei_allowlist.json"), encoding="utf-8"))
    ids = {g: {t["id"]: t for t in v["items"]} for g, v in al["groups"].items()}
    viol, tmpl = [], {}
    for g in ("tech", "exposure"):
        for p in sorted(glob.glob(os.path.join(RS.NUCLEI_ALLOW_DIR, g, "*.yaml"))):
            doc = yaml.safe_load(open(p, encoding="utf-8"))
            info = doc.get("info") or {}
            tags, sev = tags_of(info), str(info.get("severity", "")).lower()
            cl = info.get("classification") or {}
            why = []
            if sev != "info":
                why.append(f"severity={sev}")
            if not tags & {"tech", "exposure"}:
                why.append("khong tag tech/exposure")
            if tags & FORBID:
                why.append("tag cam " + ",".join(sorted(tags & FORBID)))
            if "cve" in tags or str(doc.get("id", "")).upper().startswith("CVE-") or cl.get("cve-id"):
                why.append("CVE")
            t = ids[g].get(doc.get("id"))
            if not t or hashlib.sha256(open(p, "rb").read()).hexdigest() != t["sha256"]:
                why.append("khong khop allowlist ghim")
            if why:
                viol.append({"group": g, "id": doc.get("id"), "why": why})
            tmpl[(g, doc.get("id"))] = {"group": g, "id": doc.get("id"), "tags": sorted(tags), "severity": sev,
                                        "name": info.get("name"), "reqs": template_requests(doc)}
    return {"n_files": len(tmpl), "violations": viol}, tmpl


def zeek_http(build):
    lines = ST.read_lines(os.path.join(build, "zeek", "logs", "http.log"))
    f = next(x for x in lines if x.startswith("#fields")).split("\t")[1:]
    return [dict(zip(f, x.split("\t"))) for x in lines if not x.startswith("#")]


def main(v, container):
    build = os.path.join(ROOT, "build", v)
    m = json.load(open(os.path.join(build, "resolved_manifest.json"), encoding="utf-8"))
    host = next(h for h in m["hosts"] if h["container"] == container)
    att = slot_of(m).role_ip("attacker")
    al, tmpl = audit_allowlist()
    rows = [r for r in zeek_http(build) if r["id.resp_h"] == host["ip"] and r["id.orig_h"] == att]
    # cua so nuclei: request co User-Agent cua Nuclei (Nuclei gui UA ngau nhien) -> dung ghep template thay UA
    comp = [(k, meth, re.compile(rx)) for k, t in tmpl.items() for meth, rx in t["reqs"]]
    per_t, unmatched = defaultdict(list), Counter()
    for r in rows:
        meth, uri = r["method"], r["uri"]
        hits = sorted({k for k, mm, rx in comp if mm == meth and rx.match(uri)})
        if not hits:
            unmatched[(meth, uri.split("?")[0])] += 1
            continue
        for k in hits:
            per_t[k].append({"ts": float(r["ts"]), "method": meth, "uri": uri, "status": r["status_code"],
                             "req_len": r.get("request_body_len"), "resp_len": r.get("response_body_len"),
                             "ambiguous": len(hits)})
    res = {"variant": v, "container": container, "app": host["app"], "ip": host["ip"], "allowlist": al,
           "n_requests_to_app": len(rows), "n_matched": sum(1 for r in rows) - sum(unmatched.values()),
           "templates": sorted(({**{k2: tmpl[k][k2] for k2 in ("group", "id", "tags", "severity", "name")},
                                 "n": len(x), "first_ts": min(y["ts"] for y in x),
                                 "requests": x} for k, x in per_t.items()), key=lambda t: t["first_ts"]),
           "unmatched_top": [[list(k), n] for k, n in unmatched.most_common(30)]}
    res["severity_counts"] = dict(Counter(t["severity"] for t in res["templates"]))
    res["cve_templates"] = [t["id"] for t in res["templates"] if "cve" in t["tags"] or str(t["id"]).upper().startswith("CVE-")]
    out = os.path.join(ROOT, "exports", "p4", "diag", f"nuclei_audit_{v}_{container}.json")
    ST.write_json_atomic(out, res)
    print(json.dumps({k: res[k] for k in ("n_requests_to_app", "n_matched", "severity_counts", "cve_templates")},
                     default=str), "allowlist:", al["n_files"], "vi pham:", len(al["violations"]),
          "templates cham app:", len(res["templates"]))
    return res


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
