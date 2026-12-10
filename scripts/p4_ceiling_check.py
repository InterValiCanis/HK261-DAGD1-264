"""Kiem tra DOC LAP cong thuc tran (recall kha dat) cua mot bien the P4.

    python scripts/p4_ceiling_check.py t01-s1 [--src <thu muc sao luu {export/}>] [--diag <diag_x.json>]

Doc lap voi reconf.lib.score / v2.gt.routes: tu chuan hoa duong dan va tu dich mau route sang regex.
  1. Recall theo loai tinh lai tu gt.json + attacker_facts.json, doi chieu lib_result.json (recall_main).
  2. Tang: |GT| = tim thay + truot (moi loai); truot = tong nhan taxonomy (diag) moi loai; (i)/(ii) tinh lai tu so dem.
  3. Mau tat dinh 10 tim thay / 10 truot moi loai (chon theo sha256 gia tri) kem bang chung.
Ket qua: exports/p4/diag/ceiling_check_<v>.json/.md; exit 1 neu bat ky kiem tra nao truot.
"""
import hashlib, json, os, re, sys
from collections import defaultdict
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXP = os.path.join(ROOT, "exports", "p4")
TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")
U, M4 = {"U1", "U2", "U3"}, {"M4"}
_NUM = re.compile(r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-fA-F]{24,})$")


def norm_path(p):
    """Chuan hoa doc lap: bo query, doan so/uuid/hex dai -> {id}, bo '/' cuoi (tru '/')."""
    p = urlsplit(p if p.startswith("/") else "/" + p).path or "/"
    segs = ["{id}" if _NUM.match(s) else s for s in p.split("/")]
    p = "/".join(segs)
    return p.rstrip("/") or "/"


def route_rx(route):
    """Mau route GT -> regex doc lap: ** nhieu doan, * mot doan, {x} mot doan hoac placeholder."""
    r = norm_path(route.split("?")[0])
    out, i = [], 0
    while i < len(r):
        if r.startswith("**", i):
            out.append(".*")
            i += 2
        elif r[i] == "*":
            out.append("[^/]*")
            i += 1
        elif r[i] == "{":
            j = r.index("}", i)
            out.append(r"[^/]+")
            i = j + 1
        else:
            out.append(re.escape(r[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def query_rx(route):
    """Route GT co query (vd '/?rest_route=/wp/v2/users') -> regex cho query; None neu route khong co query.
    Route co query chi khop fact co CUNG query (khong suy tu '/'); {x} trong gia tri -> mot gia tri bat ky."""
    if "?" not in route:
        return None
    q = route.split("?", 1)[1]
    out = re.sub(r"\\\{[^}]*\\\}", "[^&]+", re.escape(q))
    return re.compile("^" + out + "$")


def independent_hits(gt, facts):
    g = defaultdict(dict)
    for f in gt["facts"]:
        g[f["type"]][f["value"]] = f
    ep = {v: f for v, f in g["endpoint"].items()}
    att = defaultdict(list)
    for f in facts:
        att[f["type"]].append(f)
    hits = {t: {} for t in TYPES}
    for t in ("domain_dns", "ip", "service", "technology"):
        vals = {f["value"]: f for f in att[t]}
        for v in g[t]:
            if v in vals:
                hits[t][v] = vals[v]
    by_origin = defaultdict(list)
    for f in att["endpoint"]:
        a = f.get("attrs") or {}
        raw = a.get("path") or urlsplit(f["value"]).path
        q = urlsplit(raw).query or urlsplit(f["value"]).query
        by_origin[a.get("origin")].append((norm_path(raw), q, f))
    for v, f in g["endpoint"].items():
        a = f["attributes"]
        rx, qrx = route_rx(a["route"]), query_rx(a["route"])
        for pth, q, af in by_origin.get(a["origin"], []):
            if rx.match(pth) and (qrx is None or qrx.match(q)):
                hits["endpoint"][v] = af
                break
    exp_att = defaultdict(list)
    for f in att["exposure"]:
        a = f.get("attrs") or {}
        exp_att[(a.get("rule"), a.get("origin"))].append((norm_path(a.get("path") or "/"), f))
    exact = {f["value"]: f for f in att["exposure"]}
    for v, f in g["exposure"].items():
        if v in exact:
            hits["exposure"][v] = exact[v]
            continue
        a = f["attributes"]
        e = ep.get(a.get("endpoint"))
        if not e:
            continue
        rx = route_rx(e["attributes"]["route"])
        for pth, af in exp_att.get((a["rule"], e["attributes"]["origin"]), []):
            if rx.match(pth):
                hits["exposure"][v] = af
                break
    return g, hits


def pick(values, n=10):
    return sorted(values, key=lambda v: hashlib.sha256(v.encode()).hexdigest())[:n]


def main(v, src=None, diag=None):
    e = os.path.join(src, "export") if src else os.path.join(EXP, v)
    gt = json.load(open(os.path.join(e, "gt.json"), encoding="utf-8"))
    facts = json.load(open(os.path.join(e, "attacker_facts.json"), encoding="utf-8"))
    lr = json.load(open(os.path.join(e, "lib_result.json"), encoding="utf-8"))
    g, hits = independent_hits(gt, facts)
    checks, per, samples = [], {}, {}
    labels = None
    if diag:
        d = json.load(open(diag, encoding="utf-8"))["variants"][v]
        labels = defaultdict(dict)
        for x in d["items"]:
            labels[x["type"]][x["value"]] = (x["label"], x["evidence"])
    for t in TYPES:
        tot, found = len(g[t]), len(hits[t])
        missed = sorted(set(g[t]) - set(hits[t]))
        lib = lr["recall_main"]["per_type"][t]
        per[t] = {"total": tot, "found": found, "missed": len(missed),
                  "lib_found": lib["found"], "lib_total": lib["total"]}
        checks.append((f"{t}: doc lap {found}/{tot} == lib {lib['found']}/{lib['total']}",
                       (found, tot) == (lib["found"], lib["total"])))
        checks.append((f"{t}: tong = tim thay + truot ({tot} = {found} + {len(missed)})", tot == found + len(missed)))
        if labels is not None:
            lab_n = defaultdict(int)
            for m in missed:
                lab_n[labels[t].get(m, ("KHONG_NHAN", None))[0]] += 1
            per[t]["labels"] = dict(lab_n)
            checks.append((f"{t}: truot = tong nhan ({len(missed)} = {sum(lab_n.values())}), khong muc thieu nhan",
                           len(missed) == sum(lab_n.values()) and "KHONG_NHAN" not in lab_n))
            checks.append((f"{t}: moi muc nhan trong diag deu la muc truot that", set(labels[t]) == set(missed)))
            per[t]["U"] = sum(n for k, n in lab_n.items() if k in U)
            per[t]["M4"] = sum(n for k, n in lab_n.items() if k in M4)
        samples[t] = {"found": [{"gt": x, "attacker": hits[t][x]["value"], "action": hits[t][x].get("action"),
                                 "step": hits[t][x].get("step")} for x in pick(list(hits[t]))],
                      "missed": [{"gt": x, "label": (labels[t].get(x, (None,))[0] if labels else None),
                                  "evidence": (labels[t].get(x, (None, None))[1] if labels else None)}
                                 for x in pick(missed)]}
    rs = [per[t]["found"] / per[t]["total"] for t in TYPES if per[t]["total"]]
    macro = round(sum(rs) / len(rs), 4)
    # thu vien lam tron recall tung loai (4 chu so) TRUOC khi lay trung binh -> chenh <= 1e-4 la do lam tron
    checks.append((f"macro doc lap {macro} ~ lib {lr['recall_main']['macro']} (|d| <= 1e-4, do lam tron)",
                   abs(macro - lr["recall_main"]["macro"]) <= 1e-4))
    out = {"variant": v, "per_type": per, "macro": macro, "checks": [{"check": c, "ok": ok} for c, ok in checks],
           "samples": samples}
    if labels is not None:
        def adj(drop):
            r = []
            for t in TYPES:
                den = per[t]["total"] - per[t]["U"] - (per[t]["M4"] if drop else 0)
                if den > 0:
                    r.append(per[t]["found"] / den)
            return round(sum(r) / len(r), 4)
        out["recall_i"], out["recall_ii"] = adj(False), adj(True)
        if diag:
            d = json.load(open(diag, encoding="utf-8"))["variants"][v]
            checks2 = [(f"(i) doc lap {out['recall_i']} ~ diag {d['recall_i_drop_U']['macro']} (|d| <= 1e-4)",
                        abs(out["recall_i"] - d["recall_i_drop_U"]["macro"]) <= 1e-4),
                       (f"(ii) doc lap {out['recall_ii']} ~ diag {d['recall_ii_drop_U_M4']['macro']} (|d| <= 1e-4)",
                        abs(out["recall_ii"] - d["recall_ii_drop_U_M4"]["macro"]) <= 1e-4)]
            out["checks"] += [{"check": c, "ok": ok} for c, ok in checks2]
    out["ok"] = all(c["ok"] for c in out["checks"])
    os.makedirs(os.path.join(EXP, "diag"), exist_ok=True)
    base = os.path.join(EXP, "diag", f"ceiling_check_{v}")
    with open(base + ".json", "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False, default=str)
    md = [f"# Kiem tra cong thuc tran doc lap - {v}", "", f"ok = {out['ok']}", ""]
    md += [f"- [{'x' if c['ok'] else ' '}] {c['check']}" for c in out["checks"]]
    for t in TYPES:
        md += ["", f"## {t}", "", "| tim thay (GT) | fact attacker | action |", "|---|---|---|"]
        md += [f"| `{x['gt']}` | `{x['attacker']}` | {x['action']} |" for x in samples[t]["found"]]
        md += ["", "| truot (GT) | nhan | bang chung |", "|---|---|---|"]
        md += [f"| `{x['gt']}` | {x['label']} | {json.dumps(x['evidence'], ensure_ascii=False)[:160]} |"
               for x in samples[t]["missed"]]
    with open(base + ".md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    return out


if __name__ == "__main__":
    v = sys.argv[1]
    src = sys.argv[sys.argv.index("--src") + 1] if "--src" in sys.argv else None
    diag = sys.argv[sys.argv.index("--diag") + 1] if "--diag" in sys.argv else None
    r = main(v, src, diag)
    for c in r["checks"]:
        print(("OK  " if c["ok"] else "SAI ") + c["check"])
    sys.exit(0 if r["ok"] else 1)
