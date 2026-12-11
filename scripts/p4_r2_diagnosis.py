"""TASK 19 - chan doan cho vong 2 (OFFLINE, khong sua thu vien): moi muc truot nhan M1/M2/M3 (tru domain_dns) cua log
vong 1 -> route co duoc THAM CHIEU trong tai nguyen cong khai attacker da nhan khong, extractor co phat ra khong, vi sao.

    python scripts/p4_r2_diagnosis.py --src D:/round1_src --assets <thu muc tai nguyen trich tu image ghim>
    -> exports/p4/round1/r2_diagnosis.{json,md}

Tai nguyen tham chieu (--assets) trich tu image DA GHIM (docker cp / container --network none, khong qua lab):
  juice/          /juice-shop/frontend/dist/frontend (phuc vu tai /)
  prom/           /assets/index-*.js cua Prometheus (phuc vu tai /assets/)
  tr/             /dashboard/assets/index-*.js cua Traefik; tr_html/ /dashboard/ (window.APIUrl)
  grafana_build/  /usr/share/grafana/public/build (phuc vu tai /public/build/)
  wp_admin/       ma nguon trang quan tri WordPress (route chi tham chieu o day -> trang sau dang nhap)
  WordPress/Ghost con lai: HTML sinh dong, khong tai lap offline -> server_rendered_unverified (khong tinh)
Lan theo: (a) tham chieu dang chuoi "/route" -> extractor (_JS_PATH / links_of / json_links cua attack_worker) phat ra;
(b) template `${x}/route` hoac ghep `base + "/route"`; (c) tien to API + doan tuong doi (`/api/v1` + `/labels`);
(d) duong dan tuong doi khong '/' dau ("public/openapi3.json"); (e) khong co trong tai nguyen cong khai -> chi ma nguon
may chu (nguon oracle: manifest route). Nhan va GT: p4_diag (luat da khoa). File tai: proxy log (200) cua attacker.
"""
import argparse
import glob
import json
import os
import re
import sys
from collections import Counter, defaultdict
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import attack_worker as W  # noqa: E402
import p4_diag as PD  # noqa: E402
from reconf.lib import score as SC, storage as ST  # noqa: E402

VALID = ["t01-s1", "t01-s2", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2"]      # t02-s1 vong 1 KHONG HOP LE
OUT = os.path.join(ROOT, "exports", "p4", "round1", "r2_diagnosis")
# app -> [(thu muc con trong --assets, tien to URL phuc vu | None = ma nguon may chu)]
CORPUS = {"juice-shop": [("juice", "/")], "prometheus": [("prom", "/assets/")],
          "traefik": [("tr", "/dashboard/assets/"), ("tr_html", "/dashboard/")],
          "grafana": [("grafana_build", "/public/build/")],
          "wordpress": [("wp_admin", None)]}
SERVER_RENDERED = {"wordpress", "ghost"}      # HTML do may chu sinh dong: grep ma nguon KHONG chung minh tham chieu
TEXT_EXT = (".js", ".mjs", ".html", ".php", ".hbs", ".json")
# nguyen nhan -> (mo ta, thu duoc bang ky thuat chung khong can wordlist moi?)
CAUSES = {
    "js_template_prefix": ("JS co route trong template `${host}/route` - regex _JS_PATH doi dau nhay ngay truoc '/'", True),
    "js_concat_base": ("JS ghep tien to + doan: `host + \"/doan\"` / apiPrefix + `/doan` - extractor phat doan rieng (404 o goc)", True),
    "js_relative_noslash": ("JS co duong dan tuong doi khong '/' dau (vd \"public/openapi3.json\") - regex bo qua", True),
    "js_param_route": ("Route tham so: goc (vd /api/Products) co trong JS, gia tri tham so do JS ghep luc chay (`${host}/${id}`) - can thu gia tri mau / lay id tu phan hoi danh sach", True),
    "js_literal_not_fetched": ("Chuoi \"/route\" co trong JS cong khai nhung file JS do attacker khong tai (chunk lazy/import tuong doi)", True),
    "js_literal_emitted_not_requested": ("Extractor phat \"/route\" nhung ung vien khong duoc hoi (tran crawl/thu tu)", True),
    "server_rendered_unverified": ("WordPress/Ghost: HTML do may chu sinh dong, khong tai lap offline duoc - CHUA xac minh tham chieu (khong tinh)", False),
    "admin_only_page": ("Chi tham chieu trong trang quan tri sau dang nhap (wp-admin) - ung vien U1, khong thu bang ky thuat chung", False),
    "not_in_public_assets": ("Khong co trong tai nguyen cong khai da trich - chi ma nguon/tai lieu may chu (oracle: manifest route)", False),
    "no_corpus": ("App khong co tai nguyen tham chieu trich duoc offline (minio/phpmyadmin) - chua xac minh tham chieu", False),
    "m3_precondition": ("M3: tien dieu kien khong dat (origin/cong chua duoc probe, action khong chay)", False),
    "other_type": ("ip/service/technology/exposure khong gan endpoint", False),
}


def read_corpus(base):
    files = {}
    for app, parts in CORPUS.items():
        for sub, url in parts:
            d = os.path.join(base, sub)
            for f in glob.glob(os.path.join(d, "**", "*"), recursive=True):
                if os.path.isfile(f) and f.endswith(TEXT_EXT) and not f.endswith(".map"):
                    rel = os.path.relpath(f, d).replace(os.sep, "/")
                    txt = open(f, encoding="utf-8", errors="replace").read()
                    files.setdefault(app, []).append({"file": f"{sub}/{rel}", "url": (url + rel) if url else None,
                                                      "text": txt})
    return files


def emitted(txt):
    em = {m for m in W._JS_PATH.findall(txt) if not m.startswith("//")
          and not m.lower().endswith(W.STATIC_EXT + (".js", ".mjs"))}
    return em


def base_route(route):
    """Tien to truoc tham so dau tien: /api/Products/{id} -> /api/Products"""
    segs = route.split("/")
    out = []
    for s in segs:
        if "{" in s:
            break
        out.append(s)
    return "/".join(out) or "/"


def find_ref(route, corpus):
    """-> (loai, file, url, trich) | None. Thu tu: literal "/route" -> template -> ghep -> tuong doi."""
    r = base_route(route)
    q = re.escape(r)
    for f in corpus:
        t = f["text"]
        if re.search(r"[\"'`]" + q + r"[\"'`?/]", t):
            return "literal", f, _ctx(t, r)
    for f in corpus:
        if re.search(r"\}" + q + r"[\"'`?/]", f["text"]):
            return "template", f, _ctx(f["text"], r)
    segs = [s for s in r.split("/") if s]
    for k in range(1, len(segs)):                            # tien to API o BAT KY file nao cua app (vd HTML dashboard)
        frag, base = "/" + "/".join(segs[k:]), r"\\?/".join(re.escape(x) for x in segs[:k])
        if not any(re.search(r"[\"'`/]" + base + r"\\?[\"'`/]", f["text"]) for f in corpus):
            continue
        for f in corpus:
            t = f["text"]
            if re.search(r"[\"'`}]" + re.escape(frag) + r"[\"'`?/]", t):
                return "concat", f, _ctx(t, frag)
    for f in corpus:
        if re.search(r"[\"'`]" + re.escape(r.lstrip("/")) + r"[\"'`?/]", f["text"]):
            return "relative", f, _ctx(f["text"], r.lstrip("/"))
    return None


def _ctx(t, s):
    i = t.find(s)
    return t[max(0, i - 60):i + len(s) + 30].replace("\n", " ") if i >= 0 else None


def classify(app, route, ev, corpus, fetched_ok, emitted_by_file):
    if app not in CORPUS and app not in SERVER_RENDERED:
        return "no_corpus", {}
    hit = find_ref(route, corpus.get(app, []))
    if not hit:
        return ("server_rendered_unverified" if app in SERVER_RENDERED else "not_in_public_assets"), {}
    kind, f, ctx = hit
    info = {"ref_kind": kind, "ref_file": f["file"], "ref_url": f["url"], "ref_ctx": ctx}
    if "{" in route and f["url"] is not None:                # route tham so: goc duoc tham chieu, can gia tri mau
        info["file_fetched"] = f["url"] in fetched_ok
        return "js_param_route", info
    if f["url"] is None:                                       # wp-admin: trang quan tri (sau dang nhap)
        return "admin_only_page", info
    info["file_fetched"] = f["url"] in fetched_ok
    if kind == "template":
        return "js_template_prefix", info
    if kind == "concat":
        return "js_concat_base", info
    if kind == "relative":
        return "js_relative_noslash", info
    if not info["file_fetched"]:
        return "js_literal_not_fetched", info
    info["emitted"] = base_route(route) in emitted_by_file.get(f["file"], set())
    return "js_literal_emitted_not_requested", info


def prefix_of(route):
    segs = [s for s in route.split("/") if s and "{" not in s]
    return "/" + "/".join(segs[:2])


def run_variant(v, src, corpus, emitted_by_file):
    PD.SRC[v] = os.path.join(src, v)
    d = PD.load(v)
    d["restarts"] = {}
    summ, hits, _ = SC.recall(d["gt"], d["fdict"])
    labels = PD.label_items(d, hits)
    PD.apply_rules(d, labels)
    gt = {(f["type"], f["value"]): f for f in d["gt"]["facts"]}
    fetched = defaultdict(set)
    for h, _p, u, st, _ts in PD.proxy_records(d):
        if st == 200:
            fetched[h].add(u.split("?")[0])
    items, ep_cause = [], {}
    for x in labels:
        if x["label"] not in ("M1", "M2", "M3") or x["type"] == "domain_dns" or x["type"] == "exposure":
            continue
        ev = x["evidence"]
        row = {"variant": v, "type": x["type"], "value": x["value"], "label": x["label"], "cause_lib": ev.get("cause_lib")}
        if x["type"] == "endpoint":
            a = gt[(x["type"], x["value"])]["attributes"]
            app, route, o = a.get("app"), a["route"], a["origin"]
            row.update(app=app, route=route, origin=o, prefix=prefix_of(route), oracle_src=a.get("src"),
                       attacker_status=ev.get("attacker_status"), lists_run_on_origin=ev.get("lists_run_on_origin"))
            if x["label"] == "M3":
                row["cause"] = "m3_precondition"
                row["m3"] = {"cause_lib": ev.get("cause_lib"), "note": ev.get("m3"),
                             "attacker_requests_to_origin": len([1 for h in fetched if h == urlsplit(o).hostname])}
            else:
                row["cause"], info = classify(app, route, ev, corpus, fetched.get(urlsplit(o).hostname, set()),
                                              emitted_by_file)
                row.update(info)
            ep_cause[x["value"]] = row
        else:
            row.update(app=x["type"], prefix=x["type"], cause="m3_precondition" if x["label"] == "M3" else "other_type",
                       m3={"cause_lib": ev.get("cause_lib")})
        items.append(row)
    for x in labels:                                         # exposure: ke thua nguyen nhan endpoint chu
        if x["type"] != "exposure" or x["label"] not in ("M1", "M2", "M3"):
            continue
        ep = (gt[("exposure", x["value"])]["attributes"] or {}).get("endpoint")
        base = ep_cause.get(ep)
        items.append({"variant": v, "type": "exposure", "value": x["value"], "label": x["label"],
                      "app": (base or {}).get("app", "-"), "prefix": (base or {}).get("prefix", "-"),
                      "route": (base or {}).get("route"), "inherited_from": ep,
                      "cause": (base or {}).get("cause", "other_type")})
    rec = sum(1 for i in items if CAUSES[i["cause"]][1])
    per = {t: dict(p) for t, p in summ["per_type"].items()}
    gain = Counter(i["type"] for i in items if CAUSES[i["cause"]][1])
    eff = [t for t in per if per[t]["total"]]
    upper = sum(min(per[t]["total"], per[t]["found"] + gain.get(t, 0)) / per[t]["total"] for t in eff) / len(eff)
    return items, {"macro": summ["macro"], "macro_upper_if_recovered": round(upper, 4),
                   "recoverable_items": rec, "recoverable_by_type": dict(gain), "items": len(items)}


def render(res):
    L = ["# TASK 19 - Chan doan muc truot vong 1 cho vong 2 (offline; KHONG sua thu vien)", "",
         f"Nguon: {res['src']}; bien the hop le: {', '.join(res['variants'])} (t02-s1 khong hop le - loai). "
         "Nhan M1/M2/M3 theo luat da khoa (p4_diag + p4_label_rules); tru domain_dns.", "",
         "Tai nguyen tham chieu trich tu image da ghim (khong qua lab): " + ", ".join(res["corpus_files"]) + ".", "",
         "## Nguyen nhan", "", "| nguyen nhan | thu duoc bang ky thuat chung | so muc | mo ta |", "|---|---|---|---|"]
    for c, n in sorted(res["by_cause"].items(), key=lambda x: -x[1]):
        L.append(f"| {c} | {'co' if CAUSES[c][1] else 'khong'} | {n} | {CAUSES[c][0]} |")
    L += ["", f"**Tong muc thu duoc bang ky thuat chung (khong wordlist moi): {res['recoverable_total']} / "
          f"{res['items_total']}** (cong tren 7 bien the).", "",
          "## (app, tien to) x nguyen nhan", "", "| app | tien to | nguyen nhan | nhan | so muc | bien the |",
          "|---|---|---|---|---|---|"]
    for r in res["groups"]:
        L.append(f"| {r['app']} | {r['prefix']} | {r['cause']} | {r['labels']} | {r['n']} | {r['variants']} |")
    L += ["", "## Can tren macro moi bien the neu thu het cac muc 'co'", "",
          "| bien the | macro vong 1 | can tren | muc thu duoc | theo loai |", "|---|---|---|---|---|"]
    for v, s in res["per_variant"].items():
        L.append(f"| {v} | {s['macro']} | {s['macro_upper_if_recovered']} | {s['recoverable_items']} | "
                 f"{s['recoverable_by_type']} |")
    L += ["", "## Vi du bang chung (1 / nguyen nhan JS)", ""]
    for c, ex in res["examples"].items():
        L.append(f"- **{c}**: {ex['app']} `{ex['route']}` <- `{ex.get('ref_file')}` (tai: {ex.get('file_fetched')}): "
                 f"`{(ex.get('ref_ctx') or '')[:160]}`")
    L += ["", "Gioi han: thu muc tai nguyen la BAN TAI LAP tu image ghim (cung ten file bam noi dung voi file attacker da "
          "tai); WordPress/Ghost chi co ma nguon sinh HTML (khong co trang da render) -> bang chung nguon; minio/"
          "phpmyadmin chua trich -> no_corpus (khong tinh vao 'thu duoc'). Can tren la lac quan theo muc (khong tinh "
          "chi phi/ngan sach)."]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="D:/round1_src")
    ap.add_argument("--assets", required=True)
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args(argv)
    corpus = read_corpus(a.assets)
    emitted_by_file = {f["file"]: emitted(f["text"]) for fs in corpus.values() for f in fs if f["url"]}
    res = {"src": a.src, "variants": a.only or VALID, "corpus_files": sorted({f["file"].split("/")[0]
                                                                             for fs in corpus.values() for f in fs}),
           "per_variant": {}, "items": []}
    for v in res["variants"]:
        items, s = run_variant(v, a.src, corpus, emitted_by_file)
        res["items"] += items
        res["per_variant"][v] = s
        print(v, s, flush=True)
    res["items_total"] = len(res["items"])
    res["by_cause"] = dict(Counter(i["cause"] for i in res["items"]))
    res["recoverable_total"] = sum(1 for i in res["items"] if CAUSES[i["cause"]][1])
    g = defaultdict(lambda: {"n": 0, "labels": Counter(), "variants": set()})
    for i in res["items"]:
        k = (i.get("app") or "-", i.get("prefix") or "-", i["cause"])
        g[k]["n"] += 1
        g[k]["labels"][i["label"]] += 1
        g[k]["variants"].add(i["variant"])
    res["groups"] = [{"app": k[0], "prefix": k[1], "cause": k[2], "n": x["n"], "labels": dict(x["labels"]),
                      "variants": len(x["variants"])} for k, x in sorted(g.items(), key=lambda kv: -kv[1]["n"])]
    res["examples"] = {}
    for i in res["items"]:
        if i["cause"].startswith("js_") or i["cause"] == "admin_only_page":
            res["examples"].setdefault(i["cause"], i)
    ST.write_json_atomic(OUT + ".json", res)
    with open(OUT + ".md", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render(res))
    return res


if __name__ == "__main__":
    main()
