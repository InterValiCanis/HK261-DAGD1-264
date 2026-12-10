"""OE-01: diff GT P3 (exports/gt/<v>/gt.json) vs P4 (exports/p4/<v>/gt.json), offline.

    python scripts/p4_gt_diff.py t04-s1 t04-s2      -> exports/p4/diag/gt_diff_t04_p3_p4.md (+ diff_t04_p3_p4_gt.json)

P3 va P4 cua CUNG (template, seed) la HAI manifest khac nhau (bo sinh doi sang bien the theo vi tri o b42dc32: ten
vhost, cong, scheme, app quan tri DB, tuy chon proxy deu doi) -> so theo URL vo nghia. Can theo vai tro:
  endpoint                : (app, route)
  exposure theo endpoint  : (app, luat, route)
  exposure theo header    : (app cua origin | "proxy-default", luat, ten header)
  technology              : gia tri;   domain_dns / ip / service : chi so dem (ten/IP/cong doi theo bien the)
Moi muc chi co o mot phia duoc gan ly do (app chi co o mot phia; server_tokens cua proxy; route khac manifest route).
"""
import json
import os
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")


def origin_apps(gt):
    return {f["attributes"]["origin"]: f["attributes"].get("app") for f in gt["facts"] if f["type"] == "endpoint"}


def keys(gt):
    """-> {type: Counter(khoa can theo vai tro)} + {khoa: [gia tri goc]} de dan chung."""
    apps = origin_apps(gt)
    eps = {f["value"]: f for f in gt["facts"] if f["type"] == "endpoint"}
    out, ex = defaultdict(Counter), defaultdict(list)
    for f in gt["facts"]:
        t, a = f["type"], f["attributes"]
        if t == "endpoint":
            k = (a.get("app"), a["route"])
        elif t == "exposure" and a.get("endpoint") in eps:
            e = eps[a["endpoint"]]["attributes"]
            k = (e.get("app"), a["rule"], e["route"])
        elif t == "exposure":
            o, hdr = f["value"].split(":", 1)[1].split("#header:")
            k = (apps.get(o) or "proxy-default", a["rule"], "header:" + hdr)
        elif t == "technology":
            k = (f["value"],)
        else:
            k = (t,)
        out[t][k] += 1
        ex[(t, k)].append(f["value"])
    return out, ex


_DATE = __import__("re").compile(r"\d{4}-\d{2}-\d{2}")


def audit_index(path, apps):
    """{(app, route): (status, verdict, detail)} tu gt_audit.jsonl (phan xu oracle tung ung vien endpoint)."""
    from urllib.parse import urlsplit
    idx = {}
    if not os.path.exists(path):
        return idx
    for ln in open(path, encoding="utf-8"):
        r = json.loads(ln)
        if r.get("kind") != "endpoint" or not r.get("url"):
            continue
        u = urlsplit(r["url"])
        o = f"{u.scheme}://{u.hostname}:{u.port or {'http': 80, 'https': 443}[u.scheme]}"
        idx[(apps.get(o), r.get("route"))] = (r.get("status"), r.get("verdict") or r.get("front_verdict"),
                                              r.get("detail") or r.get("front_detail"), r.get("location"))
    return idx


def reason(t, k, side, apps_other, opts, audits=None):
    app = k[0]
    if t == "endpoint" and _DATE.search(k[1]):
        return (f"file log theo NGAY (tu trang liet ke thu muc cua app): ten doi theo ngay chay oracle -> GT phu thuoc "
                f"ngay chay ({side})")
    if t == "endpoint" and audits and app in apps_other:
        a3, a4 = audits["P3"].get(tuple(k)), audits["P4"].get(tuple(k))
        if a3 and a4:
            return (f"cung route manifest, oracle phan khac do cau hinh app cua bien the: P3 {a3[0]} {a3[1]} "
                    f"({a3[2] or ''}{', Location ' + a3[3] if a3[3] else ''}) vs P4 {a4[0]} {a4[1]} "
                    f"({a4[2] or ''}{', Location ' + a4[3] if a4[3] else ''})")
    if t in ("endpoint", "exposure") and app not in apps_other and app != "proxy-default":
        return f"app '{app}' chi co o {side} (bien the doi app)"
    if t == "exposure" and k[2] == "header:server":
        return f"proxy server_tokens={opts.get('P4')} o P4 -> header Server kem phien ban (P3: khong co)" \
            if side == "P4" else "header Server chi co o P3"
    if t == "technology":
        return f"cong nghe chi co o {side} (app/stack cua bien the)"
    return f"route chi co o {side} (manifest route / phan xu oracle khac)"


def diff(v):
    from v2 import generate as gen
    a = json.load(open(os.path.join(ROOT, "exports", "gt", v, "gt.json"), encoding="utf-8"))
    b = json.load(open(os.path.join(ROOT, "exports", "p4", v, "gt.json"), encoding="utf-8"))
    tid, seed = v.split("-s")
    m = gen.resolve(tid, int(seed))
    opts = {"P4": (m["proxy"].get("options") or {}).get("server_tokens")}
    ka, ea = keys(a)
    kb, eb = keys(b)
    apps_a = {x for x in origin_apps(a).values()}
    apps_b = {x for x in origin_apps(b).values()}
    audits = {"P3": audit_index(os.path.join(ROOT, "exports", "gt", v, "gt_audit.jsonl"), origin_apps(a)),
              "P4": audit_index(os.path.join(ROOT, "exports", "p4", v, "gt_audit.jsonl"), origin_apps(b))}
    res = {"variant": v, "manifest_sha256": {"P3": a.get("manifest_sha256"), "P4": b.get("manifest_sha256"),
                                             "P4_resolve_now": gen.manifest_hash(m)},
           "apps": {"P3": sorted(apps_a), "P4": sorted(apps_b)},
           "origins": {"P3": sorted(origin_apps(a).items()), "P4": sorted(origin_apps(b).items())},
           "proxy_options_P4": m["proxy"].get("options"), "counts": {}, "only_P3": {}, "only_P4": {}}
    split = lambda kk: {"header": sum(n for k, n in kk["exposure"].items() if str(k[2]).startswith("header:")),
                        "endpoint": sum(n for k, n in kk["exposure"].items() if not str(k[2]).startswith("header:"))}
    res["exposure_split"] = {"P3": split(ka), "P4": split(kb)}
    for t in TYPES:
        res["counts"][t] = {"P3": sum(ka[t].values()), "P4": sum(kb[t].values())}
        if t in ("domain_dns", "ip", "service"):
            continue
        o3, o4 = ka[t] - kb[t], kb[t] - ka[t]
        res["only_P3"][t] = [{"key": list(k), "n": n, "values": ea[(t, k)][:3], "reason": reason(t, k, "P3", apps_b, opts, audits)}
                             for k, n in sorted(o3.items(), key=str)]
        res["only_P4"][t] = [{"key": list(k), "n": n, "values": eb[(t, k)][:3], "reason": reason(t, k, "P4", apps_a, opts, audits)}
                             for k, n in sorted(o4.items(), key=str)]
    return res


def render(rs):
    md = ["# OE-01: diff GT P3 vs P4 (t04)", "",
          "P3 = `exports/gt/<v>/gt.json` (commit d4761a4), P4 = `exports/p4/<v>/gt.json`. Hai ban la HAI manifest khac "
          "nhau cua cung (template, seed): tu b42dc32 bo sinh tao bien the theo vi tri (ten vhost, cong, scheme, app "
          "quan tri DB, tuy chon proxy). Vi vay so theo URL vo nghia; ben duoi can theo vai tro (app, luat, route).", "",
          "## Ket luan", "",
          "- exposure 24 -> 30 (s1): +6 = header `Server: nginx/1.27.5` o 6 origin vi proxy cua bien the P4 bat "
          "`server_tokens on` (P3 tat). Exposure theo endpoint khong doi (22 = 22).",
          "- exposure 24 -> 29 (s2): app quan tri DB doi adminer -> phpMyAdmin: -2 (adminer `/` admin_login, header "
          "x-powered-by) +7 (phpMyAdmin `/`, `/index.php` admin_login; ChangeLog, README, composer.json, package.json "
          "version_disclosure; header x-powered-by).",
          "- endpoint lech con lai: (a) file log Juice Shop `/support/logs/access.log.<ngay>` lay tu trang liet ke thu "
          "muc doi ten theo NGAY chay oracle -> GT phu thuoc ngay chay (rui ro on dinh khi dung lai GT); (b) Grafana "
          "cung route manifest nhung cau hinh bien the khac: `/livez`, `/readyz` 200 (P3) -> 302 ve /login = soft404 "
          "(P4); `/api/snapshots` 404 (P3) -> 401 (P4); (c) s2: +20 route cua phpMyAdmin thay 1 route (`/`) cua adminer.", ""]
    for r in rs:
        md += [f"## {r['variant']}", "",
               f"- manifest sha256: P3 `{(r['manifest_sha256']['P3'] or '')[:12]}`, P4 `{(r['manifest_sha256']['P4'] or '')[:12]}` "
               f"(resolve hien tai `{r['manifest_sha256']['P4_resolve_now'][:12]}`)",
               f"- app: P3 {r['apps']['P3']} | P4 {r['apps']['P4']}; tuy chon proxy P4: {r['proxy_options_P4']}", "",
               f"- exposure theo endpoint / theo header: P3 {r['exposure_split']['P3']['endpoint']} / "
               f"{r['exposure_split']['P3']['header']}, P4 {r['exposure_split']['P4']['endpoint']} / "
               f"{r['exposure_split']['P4']['header']}", "",
               "| loai | P3 | P4 | chi P3 | chi P4 |", "|---|---|---|---|---|"]
        for t in TYPES:
            c = r["counts"][t]
            n3 = sum(x["n"] for x in r["only_P3"].get(t, []))
            n4 = sum(x["n"] for x in r["only_P4"].get(t, []))
            md.append(f"| {t} | {c['P3']} | {c['P4']} | {n3 if t in r['only_P3'] else '-'} | "
                      f"{n4 if t in r['only_P4'] else '-'} |")
        for side in ("only_P3", "only_P4"):
            for t in ("technology", "exposure", "endpoint"):
                items = r[side].get(t) or []
                if not items:
                    continue
                md += ["", f"### {t} chi co o {side[5:]} ({sum(x['n'] for x in items)})", "",
                       "| khoa (app, luat, route) | n | ly do | vi du |", "|---|---|---|---|"]
                md += [f"| `{tuple(x['key'])}` | {x['n']} | {x['reason']} | `{x['values'][0]}` |" for x in items]
        md.append("")
    return "\n".join(md) + "\n"


if __name__ == "__main__":
    vs = sys.argv[1:] or ["t04-s1", "t04-s2"]
    rs = [diff(v) for v in vs]
    d = os.path.join(ROOT, "exports", "p4", "diag")
    # JSON KHONG dat ten gt*.json (tests/test_gt_schema kiem moi gt*.json trong exports theo schema GT)
    with open(os.path.join(d, "diff_t04_p3_p4_gt.json"), "w", encoding="utf-8") as fh:
        json.dump(rs, fh, indent=1, ensure_ascii=False)
    with open(os.path.join(d, "gt_diff_t04_p3_p4.md"), "w", encoding="utf-8") as fh:
        fh.write(render(rs))
    for r in rs:
        print(r["variant"], {t: (c["P3"], c["P4"]) for t, c in r["counts"].items()})
