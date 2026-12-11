"""QUYẾT ĐỊNH RESULT 21 mục 4 (OFFLINE): cận trên vòng 2 theo GT v3. Chạy bộ trích vòng 2 (round2-prep f64a10f:
attack_worker.js_extract; 9c41442: ip_sweep) trên tài nguyên công khai đã trích từ image ghim (như RESULT 19), chấm theo
GT v3: mục trượt vòng 1 (exports/gt_v3/recompute.json) nào THU ĐƯỢC, theo nhóm; cận trên macro mỗi biến thể.

    python scripts/gt_v3_r2_bound.py --assets <thu muc tai nguyen> --r2 D:/wt_round2_prep
        -> exports/gt_v3/r2_bound_v3.{md,json}

GIẢ ĐỊNH LẠC QUAN (cận trên, không tính chi phí/ngân sách/c_max):
  A1 mọi file text công khai của app trong kho được attacker tải (vòng 2 thêm chunk import tương đối; trần JS_MAX +
     JS_CHUNK_MAX = 200 file/origin KHÔNG áp ở đây) và mọi đường dẫn bộ trích phát ra đều được hỏi;
  A2 route tham số: (gốc, đuôi) từ js_extract thể hiện bằng một id bất kỳ -> khớp mẫu v3 cùng gốc/đuôi;
  A3 ip_sweep: IP trong allow_cidrs có ≥ 1 cổng trong SWEEP_PORTS mở -> fact ip + mọi service trên SWEEP_PORTS của IP đó;
     sửa DAG (mục 6) -> cổng mở được http_probe: technology có service thu thêm -> thu được; exposure header của origin
     trên service thu thêm -> thu được;
  A4 exposure theo endpoint: thu được khi endpoint chủ thu được (vòng 1 hoặc thêm).
  (TASK 25, --specs) A5 chỉ mục REST WordPress (25b): attacker thấy Link/<link> rel api.w.org (mặc định WordPress) và
     chỉ mục liệt kê MỌI route đã đăng ký (= danh sách route REST trong dump PHP của GT; show_in_index mặc định); sinh
     bằng ĐÚNG `library.rest_index_paths` của round2-prep (GET, 1 thể hiện/mẫu, id '1'); gốc `/wp-json/`, permalink
     trống -> `/?rest_route=/`;
  A6 spec OpenAPI/Swagger (25c): tài liệu .json/.yaml mà bộ trích JS phát ra và CÓ trong image ghim (Grafana
     public/openapi3.json, public/api-merged.json — `docker cp` từ digest ghim, không chạy container) được tải và
     sinh đường dẫn bằng ĐÚNG `library.openapi_paths` (GET, servers/basePath, example/default, không có -> '1').
  Ước lượng chi phí (--round1-src): mỗi origin có js_link_extract ở vòng 1 -> app theo technology của origin; Δ JS =
  số file JS trong kho - c_max JS vòng 1 của origin; Δ extracted_verify = số đường dẫn phát ra (JS + spec + REST).
  Kho: juice (/), prom (/assets/), tr + tr_html (/dashboard/), grafana_build (/public/build/), wp_includes
  (/wp-includes/), ghost_frontend. KHÔNG dùng wp_admin (sau đăng nhập). minio/phpmyadmin/adminer: không có kho.
GT v3 chỉ dùng để CHẤM (không vào bộ trích).
"""
import argparse
import importlib.util
import posixpath
import ipaddress
import json
import os
import sys
from collections import Counter
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from reconf.lib import storage as ST  # noqa: E402
from v2 import generate as gen  # noqa: E402
from v2.gt import routes as R  # noqa: E402

OUT = os.path.join(ROOT, "exports", "gt_v3", "r2_bound_v3")
CORPUS = {"juice-shop": ["juice"], "prometheus": ["prom"], "traefik": ["tr", "tr_html"], "grafana": ["grafana_build"],
          "wordpress": ["wp_includes"], "ghost": ["ghost_frontend"]}
TEXT_EXT = (".js", ".mjs", ".html", ".json", ".hbs")
TYPES = ("domain_dns", "ip", "service", "technology", "endpoint", "exposure")
VALID = ["t01-s1", "t01-s2", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2"]
REF = ["t02-s1"]                                       # vong 1 khong hop le: chi tham khao


def load_r2(r2):
    spec = importlib.util.spec_from_file_location("aw_r2", os.path.join(r2, "scripts", "attack_worker.py"))
    aw = importlib.util.module_from_spec(spec)
    sys.path.insert(0, os.path.join(r2, "scripts"))
    spec.loader.exec_module(aw)
    sys.path.pop(0)
    src = open(os.path.join(r2, "src", "reconf", "lib", "library.py"), encoding="utf-8").read()
    ns = {}
    exec(src[src.index("PORT_SETS = "):src.index("SWEEP_MAX_ADDR")], ns)  # chi hang so cong (khong nap module)
    return aw, ns["SWEEP_PORTS"]


def load_r2_lib(r2):
    """library.py cua round2-prep (ten module rieng; phu thuoc reconf.* lay tu range-v2 - da merge, giong nhau)."""
    spec = importlib.util.spec_from_file_location("library_r2", os.path.join(r2, "src", "reconf", "lib", "library.py"))
    lib = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lib)
    return lib


K0 = "http://app.example.lab:80"


def spec_paths(lib, raw_paths, app, specs):
    """A6: tai lieu .json/.yaml trong raw_paths co ban trich tu image (specs/<app>_<ten file>) -> duong dan GET."""
    out, used = set(), []
    for d in sorted(p for p in raw_paths if p.lower().endswith(lib.DOC_EXT)):
        f = os.path.join(specs, f"{app}_{posixpath.basename(d)}")
        if not os.path.exists(f):
            continue
        doc = lib.parse_doc(d, {"body_head": open(f, encoding="utf-8").read()})
        if doc is None:
            continue
        st = lib.State("example.lab", None, [])
        got = [p for _, p in lib.openapi_paths(st, K0, d, doc)]
        used.append({"doc": d, "file": os.path.basename(f), "get_paths": len(got)})
        out.update(got)
    return out, used


def rest_paths(lib, dump):
    """A5: chi muc REST dung tu dump route WordPress cua GT (cung tap route ma /wp-json/ liet ke)."""
    idx = {"namespaces": sorted({r["route"].split("/")[1] for r in dump["rest"] if r["route"].count("/") > 1}),
           "routes": {r["route"]: {"methods": r["methods"]} for r in dump["rest"]}}
    root = "/" + (dump.get("rest_prefix") or "wp-json").strip("/") + "/" if dump.get("permalink_structure") \
        else "/?rest_route=/"
    st = lib.State("example.lab", None, [])
    return root, [p for _, p in lib.rest_index_paths(st, K0, root, idx)]


def emitted_by_app(aw, assets):
    out, nfiles = {}, {}
    for app, dirs in CORPUS.items():
        paths, params, n = set(), set(), 0
        for d in dirs:
            base = os.path.join(assets, d)
            for dp, _, fs in os.walk(base):
                for f in fs:
                    if not f.endswith(TEXT_EXT):
                        continue
                    n += 1
                    rel = "/" + os.path.relpath(os.path.join(dp, f), base).replace(os.sep, "/")
                    ex = aw.js_extract(open(os.path.join(dp, f), encoding="utf-8", errors="replace").read(), rel)
                    paths.update(ex["paths"])
                    params.update(tuple(p) for p in ex["params"])
        out[app] = {"raw": paths, "js_files": sum(1 for d in dirs for dp, _, fs in os.walk(os.path.join(assets, d))
                                                    for f in fs if f.endswith((".js", ".mjs"))),
                    "paths": {R.normalize_route(p) for p in paths},
                    "params": {R.normalize_route(b + "/1" + t) for b, t in params}}
        nfiles[app] = n
    return out, nfiles


def bound(v, rec, gt, m, emitted, sweep_ports, extra=None, gain26=None):
    """extra: {app: set(duong dan chuan hoa)} them boi 25b/25c (A5/A6) cho bien the nay.
    gain26: {(loai, gia tri): nhom} thu them do sua TASK 26 (A7-A9)."""
    extra = extra or {}
    miss = rec["miss_v3_round1"]
    facts = {(f["type"], f["value"]): f for f in gt["facts"]}
    cidrs = [ipaddress.ip_network(c) for c in m["roe"]["allow_cidrs"]]
    gained, groups = set(), Counter()
    miss_set = {(x["type"], x["value"]) for x in miss}
    # A3 ip_sweep + sua DAG
    for t, val in sorted(miss_set):
        if t == "service":
            ip, rest = val.split(":", 1)
            if int(rest.split("/")[0]) in sweep_ports and any(ipaddress.ip_address(ip) in c for c in cidrs):
                gained.add((t, val))
                groups["ip_sweep_service"] += 1
    svc_by_ip = {}
    for f in gt["facts"]:
        if f["type"] == "service":
            ip, rest = f["value"].split(":", 1)
            svc_by_ip.setdefault(ip, []).append(int(rest.split("/")[0]))
    for t, val in sorted(miss_set):
        if t == "ip" and any(ipaddress.ip_address(val) in c for c in cidrs) and \
                any(p in sweep_ports for p in svc_by_ip.get(val, [])):
            gained.add((t, val))
            groups["ip_sweep_ip"] += 1
    new_svc = {v_ for t, v_ in gained if t == "service"}
    for t, val in sorted(miss_set):
        if t == "technology" and set((facts[(t, val)]["attributes"].get("services") or [])) & new_svc:
            gained.add((t, val))
            groups["dag_probe_technology"] += 1
    # A1/A2 js_v2 tren endpoint
    for x in miss:
        if x["type"] != "endpoint":
            continue
        e = emitted.get(x["app"])
        if not e and not extra.get(x["app"]):
            groups[f"no_corpus:{x['app']}"] += 1
            continue
        e = e or {"paths": set(), "params": set()}
        rx = R.pattern_regex(x["route"])
        if any(rx.match(p) for p in e["paths"]):
            gained.add(("endpoint", x["value"]))
            groups[f"js_v2_path:{x['app']}"] += 1
        elif "{" in x["route"] and any(rx.match(p) for p in e["params"]):
            gained.add(("endpoint", x["value"]))
            groups[f"js_v2_param:{x['app']}"] += 1
        elif any(rx.match(p) for p in extra.get(x["app"], {}).get("spec", ())):
            gained.add(("endpoint", x["value"]))
            groups[f"openapi_25c:{x['app']}"] += 1
        elif any(rx.match(p) for p in extra.get(x["app"], {}).get("rest", ())):
            gained.add(("endpoint", x["value"]))
            groups[f"rest_index_25b:{x['app']}"] += 1
        else:
            groups[f"not_emitted:{x['app']}"] += 1
    for key, grp in sorted((gain26 or {}).items()):
        if key not in gained:
            gained.add(key)
            groups[grp] += 1
    # A4 exposure
    found_ep = {f["value"] for f in gt["facts"] if f["type"] == "endpoint"} - {x["value"] for x in miss
                                                                             if x["type"] == "endpoint"}
    found_ep |= {v_ for t, v_ in gained if t == "endpoint"}
    name_ip = {n: f["value"] for f in gt["facts"] if f["type"] == "ip" for n in f["attributes"].get("names") or []}
    new_svc_ipport = {x.split("/")[0] for x in new_svc}
    for t, val in sorted(miss_set):
        if t != "exposure":
            continue
        a = facts[(t, val)]["attributes"]
        if a.get("endpoint") and a["endpoint"] in found_ep:
            gained.add((t, val))
            groups["exposure_endpoint_gained"] += 1
        elif a.get("service"):
            u = urlsplit(a["service"])
            ip = u.hostname if u.hostname and u.hostname[0].isdigit() else name_ip.get(u.hostname)
            port = u.port or (443 if u.scheme == "https" else 80)
            if ip and f"{ip}:{port}" in new_svc_ipport:
                gained.add((t, val))
                groups["exposure_header_dag_probe"] += 1
    per = {t: dict(rec["round1"]["v3"]["per_type"][t]) for t in TYPES}
    for t, _ in gained:
        per[t]["found"] += 1
    eff = [t for t in TYPES if per[t]["total"]]
    macro_up = sum(per[t]["found"] / per[t]["total"] for t in eff) / len(eff)
    left = Counter(f"{x['type']}|{x['app']}" for x in miss if (x["type"], x["value"]) not in gained)
    return {"round1_v3": rec["round1"]["v3"]["macro"], "upper_r2_v3": round(macro_up, 4),
            "gained": len(gained), "gained_by_group": dict(groups),
            "gained_by_type": dict(Counter(t for t, _ in gained)), "still_missed": dict(left),
            "per_type_upper": {t: f"{per[t]['found']}/{per[t]['total']}" for t in TYPES},
            "gained_items": sorted(f"{t}|{v_}" for t, v_ in gained)}


APPS = tuple(CORPUS)


def cost_estimate(v, src, emitted, extra_v, sweep_ports, m, r1):
    """Uoc luong Δ chi phi vong 2 (TASK 25) tren cac origin co js_link_extract o vong 1."""
    rows = [json.loads(x) for x in open(os.path.join(src, v, "export", "lib_log.jsonl"), encoding="utf-8")]
    facts = json.load(open(os.path.join(src, v, "export", "attacker_facts.json"), encoding="utf-8"))
    tech = {}
    for f in facts:
        if f["type"] == "technology" and f["value"] in APPS and (f.get("attrs") or {}).get("origin"):
            tech.setdefault(f["attrs"]["origin"], f["value"])
    per, d_js, d_ver, unknown = [], 0, 0, 0
    for r in rows:
        if r["action"] != "js_link_extract" or r.get("decision") != "ok":
            continue
        app = tech.get(r["target"])
        if app is None:
            unknown += 1
            continue
        e = emitted.get(app) or {"raw": set(), "params": set(), "js_files": 0}
        dj = max(0, e["js_files"] - (r.get("c_max") or 0))
        dv = len(e["raw"]) + len(e["params"]) + len(extra_v.get(app, {}).get("spec", ())) + \
            len(extra_v.get(app, {}).get("rest", ()))
        per.append({"origin": r["target"], "app": app, "d_js": dj, "d_verify": dv})
        d_js += dj
        d_ver += dv
    wp = [o for o, a in tech.items() if a == "wordpress"] if "wordpress" in extra_v else []
    for o in wp:                                              # origin WordPress khong co js_link_extract vong 1
        if not any(p["origin"] == o for p in per):
            n = len(extra_v["wordpress"]["rest"])
            per.append({"origin": o, "app": "wordpress", "d_js": 0, "d_verify": n})
            d_ver += n
    hosts = sum(ipaddress.ip_network(c).num_addresses - 2 for c in m["roe"]["allow_cidrs"])
    sweep = hosts * len(sweep_ports)
    c1, w1 = r1["run"]["C_lib"], r1["run"]["wall_s"]
    d = d_js + d_ver + sweep
    return {"origins": per, "unknown_app_origins": unknown, "d_js": d_js, "d_verify": d_ver, "ip_sweep_cmax": sweep,
            "C_lib_round1": c1, "C_lib_r2_est": c1 + d, "wall_s_round1": w1,
            # Δ thoi gian: extracted/JS ~ 1 request / (1/40 s); ip_sweep ~ 1 s / IP vang (het gio connect, changelog 9);
            # Nuclei -rl 19 ~ +5,8 phut/run (changelog TASK 14)
            "wall_s_r2_est": round(w1 + (d_js + d_ver) / 40 + hosts * 1.0 + 5.8 * 60)}


def task26_gains(v, rec, m, sig):
    """A7 ten goc NOERROR -> domain_dns; A8 api_docs cho chi muc REST khi endpoint da co o vong 1 (signal_audit:
    endpoint_found_rule_not_applied); A9 technology: header tren phan hoi khong-2xx (signal_audit: server_header_on_non2xx)
    va Traefik qua chung chi mac dinh theo IP khi proxy la traefik co cong TLS (kiem thanh phan traefik_cert)."""
    out = {}
    causes = {(r["type"], r["value"]): r["cause"] for r in (sig or {}).get("rows", [])}
    for x in rec["miss_v3_round1"]:
        t, val = x["type"], x["value"]
        if t == "domain_dns" and val == m["domain"]:
            out[(t, val)] = "apex_noerror_26"
        elif t == "exposure" and val.startswith("api_docs:") and causes.get((t, val)) == "endpoint_found_rule_not_applied":
            out[(t, val)] = "api_docs_rest_index_26"
        elif t == "technology" and causes.get((t, val)) == "server_header_on_non2xx":
            out[(t, val)] = "header_any_status_26"
        elif t == "technology" and val == "traefik" and (m.get("proxy") or {}).get("app") == "traefik" and \
                (m["proxy"].get("tls_listen") or []):
            out[(t, val)] = "tls_default_cert_26"
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--assets", required=True)
    ap.add_argument("--r2", default="D:/wt_round2_prep")
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--specs", help="thu muc spec trich tu image ghim (<app>_<ten file>) -> A5/A6 (TASK 25)")
    ap.add_argument("--round1-src", default="D:/round1_src", help="log vong 1 (lib_log/attacker_facts) -> uoc luong chi phi")
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--signal", help="exports/gt_v3/signal_audit.json -> A7-A9 (TASK 26)")
    a = ap.parse_args(argv)
    aw, sweep = load_r2(a.r2)
    sig = json.load(open(a.signal, encoding="utf-8")) if a.signal else None
    lib = load_r2_lib(a.r2) if a.specs else None
    emitted, nfiles = emitted_by_app(aw, a.assets)
    rec = json.load(open(os.path.join(ROOT, "exports", "gt_v3", "recompute.json"), encoding="utf-8"))
    r1sum = json.load(open(os.path.join(ROOT, "exports", "p4", "round1", "summary.json"), encoding="utf-8"))["variants"]
    spec_by_app, docs_used = {}, {}
    if lib:
        for app, e in emitted.items():
            sp, used = spec_paths(lib, e["raw"], app, a.specs)
            if sp:
                spec_by_app[app], docs_used[app] = sp, used
    res = {"r2_commit": os.popen(f'git -C "{a.r2}" rev-parse --short HEAD').read().strip(), "sweep_ports": sweep,
           "corpus_files": nfiles, "emitted_counts": {k: {"paths": len(v["paths"]), "params": len(v["params"]),
                                                         "js_files": v["js_files"]} for k, v in emitted.items()},
           "task25": bool(lib), "task26": bool(sig), "docs_used": docs_used,
           "spec_paths": {k: len(v) for k, v in spec_by_app.items()}, "variants": {}}
    if lib:
        res["library_config_sha256"] = lib.library_config_sha256()
    for v in VALID + REF:
        tid, seed = v.split("-s")
        m = gen.resolve(tid, int(seed))
        gt = json.load(open(os.path.join(a.v3, v, "run1", "gt_v3_final.json"), encoding="utf-8"))
        extra = {app: {"spec": {R.normalize_route(p) for p in sp}} for app, sp in spec_by_app.items()}
        rest_info = None
        if lib:
            dumps = json.load(open(os.path.join(a.v3, v, "run1", "raw_dumps.json"), encoding="utf-8"))
            for key, dump in sorted(dumps.items()):
                if key.endswith("_wp_routes.json"):
                    root, rp = rest_paths(lib, dump)
                    extra.setdefault("wordpress", {}).setdefault("rest", set()).update(R.normalize_route(p) for p in rp)
                    rest_info = {"root": root, "get_paths": len(rp)}
        g26 = task26_gains(v, rec[v], m, sig.get(v)) if sig else None
        res["variants"][v] = dict(bound(v, rec[v], gt, m, emitted, sweep, extra, g26), valid=v in VALID,
                                  rest_index=rest_info)
        if rest_info and rest_info["root"].startswith("/?"):
            # DO NHAY (KHONG doi luat): chi muc dang ?rest_route= ma GT v3 cham dang /wp-json/ -> neu coi tuong duong
            alt = {k_: dict(v_) for k_, v_ in extra.items()}
            alt["wordpress"]["rest"] = set()
            for key, dump in sorted(dumps.items()):
                if key.endswith("_wp_routes.json"):
                    alt["wordpress"]["rest"].update(R.normalize_route(p) for p in
                                                    rest_paths(lib, dict(dump, permalink_structure="/%postname%/"))[1])
            res["variants"][v]["sensitivity_rest_route_equiv"] = bound(v, rec[v], gt, m, emitted, sweep, alt,
                                                                       g26)["upper_r2_v3"]
        if lib and a.round1_src and os.path.isdir(os.path.join(a.round1_src, v)):
            res["variants"][v]["cost"] = cost_estimate(v, a.round1_src, emitted, {
                app: {"spec": spec_by_app.get(app, ()), "rest": rp if app == "wordpress" and rest_info else ()}
                for app in APPS}, sweep, m, r1sum[v])
        x = res["variants"][v]
        print(v, x["round1_v3"], "->", x["upper_r2_v3"], "gained", x["gained"], flush=True)
    ST.write_json_atomic(a.out + ".json", res)
    ST.write_text_atomic(a.out + ".md", render(res))


def _f(x):
    return f"{x:.4f}".replace(".", ",")


def render(res):
    L = ["# Cận trên vòng 2 theo GT v3 (OFFLINE, lạc quan) — QUYẾT ĐỊNH RESULT 21 mục 4"
         + (" + TASK 25 (25a–c)" if res.get("task25") else "") + (" + TASK 26" if res.get("task26") else ""), "",
         *(["Thêm TASK 26 (A7–A9): A7 tên gốc NOERROR → domain_dns; A8 api_docs cho chỉ mục REST khi endpoint đã có ở "
            "vòng 1; A9 technology từ header trên phản hồi không-2xx (signal_audit) và Traefik qua chứng chỉ mặc định "
            "theo IP (kiểm thành phần traefik_cert). Mục 26 chẩn đoán: exports/gt_v3/signal_audit.md.", ""]
           if res.get("task26") else []),
         f"Bộ trích vòng 2: round2-prep {res['r2_commit']} (`attack_worker.js_extract`; ip_sweep trên SWEEP_PORTS "
         f"{res['sweep_ports']}). Kho tài nguyên trích từ image ghim (như RESULT 19): "
         + ", ".join(f"{k} {n} file" for k, n in res["corpus_files"].items()) + ".", "",
         "**Giả định lạc quan** (cận trên, không tính chi phí/ngân sách): A1 mọi file text công khai của app được tải và mọi "
         "đường dẫn phát ra được hỏi (không áp trần 200 file JS/origin); A2 route tham số khớp bằng một id bất kỳ; A3 "
         "ip_sweep thấy mọi IP trong allow_cidrs có cổng web mở, sửa DAG làm http_probe mọi cổng mở (technology / header "
         "trên service thu thêm); A4 exposure theo endpoint thu được khi endpoint chủ thu được. WordPress/Ghost chỉ phần "
         "JS công khai (wp-includes, frontend Ghost); wp-admin không tính; minio/phpMyAdmin/Adminer không có kho.", "",
         "| biến thể | vòng 1 (v3) | cận trên vòng 2 (v3) | thu thêm | đạt 0,85? | " + " | ".join(TYPES) + " |",
         "|---|---|---|---|---|" + "---|" * len(TYPES)]
    for v, x in res["variants"].items():
        tag = "" if x["valid"] else " (tk)"
        L.append(f"| {v}{tag} | {_f(x['round1_v3'])} | {_f(x['upper_r2_v3'])} | {x['gained']} | "
                 f"{'đạt' if x['upper_r2_v3'] >= 0.85 else 'chưa'} | " + " | ".join(x["per_type_upper"][t] for t in TYPES) + " |")
    L += ["", "## Mục thu thêm theo nhóm (gộp biến thể hợp lệ)", "", "| nhóm | số |", "|---|---|"]
    c = Counter()
    for v, x in res["variants"].items():
        if x["valid"]:
            c.update(x["gained_by_group"])
    L += [f"| {k} | {n} |" for k, n in sorted(c.items(), key=lambda kv: -kv[1])]
    L += ["", "## Còn trượt sau cận trên (loại|app, gộp hợp lệ)", "", "| loại\\|app | số |", "|---|---|"]
    c = Counter()
    for v, x in res["variants"].items():
        if x["valid"]:
            c.update(x["still_missed"])
    L += [f"| {k.replace('|', '\\|')} | {n} |" for k, n in c.most_common()]
    if res.get("task25"):
        L += ["", "## TASK 25: tài liệu API dùng (A5/A6) và ước lượng chi phí", "",
              f"library_config_sha256 (round2-prep): `{res.get('library_config_sha256')}`", "",
              "Spec (A6): " + "; ".join(f"{app}: " + ", ".join(f"{u['doc']} ({u['get_paths']} GET)" for u in us)
                                       for app, us in res["docs_used"].items()), "",
              "| biến thể | gốc REST (A5) | GET REST | origin JS v1 | Δ JS | Δ extracted_verify | c_max ip_sweep | "
              "C_lib v1 | C_lib v2 (ước lượng) | giờ v1 | giờ v2 (ước lượng) |", "|---|---|---|---|---|---|---|---|---|---|---|"]
        for v, x in res["variants"].items():
            c, ri = x.get("cost") or {}, x.get("rest_index") or {}
            L.append(f"| {v} | {ri.get('root', '-')} | {ri.get('get_paths', '-')} | {len(c.get('origins', []))} | "
                     f"{c.get('d_js', '-')} | {c.get('d_verify', '-')} | {c.get('ip_sweep_cmax', '-')} | "
                     f"{c.get('C_lib_round1', '-')} | {c.get('C_lib_r2_est', '-')} | "
                     f"{round(c['wall_s_round1'] / 3600, 2) if c else '-'} | "
                     f"{round(c['wall_s_r2_est'] / 3600, 2) if c else '-'} |")
        sens = {v: x["sensitivity_rest_route_equiv"] for v, x in res["variants"].items()
                if "sensitivity_rest_route_equiv" in x}
        if sens:
            L += ["", "**Độ nhạy (không đổi luật, CẦN SV quyết):** biến thể permalink trống — attacker thấy chỉ mục REST dạng "
                  "`/?rest_route=/` (Link của WordPress), GT v3 chấm dạng `/wp-json/…`; nếu coi hai dạng tương đương "
                  "(cùng handler REST): " + "; ".join(f"{v} {_f(res['variants'][v]['upper_r2_v3'])}"
                                                     f" → {_f(u)}" for v, u in sens.items()) + "."]
        L += ["", "Δ JS = file JS trong kho − c_max JS vòng 1 của origin (trần 100 bỏ); Δ extracted_verify = đường dẫn trích "
              "(JS + tham số + spec + REST) / origin; giờ v2 = giờ v1 + (Δ JS + Δ extracted)/40 + 1 s × IP trong dải "
              "(ip_sweep) + 5,8 phút (Nuclei -rl 19). Lạc quan về số file JS tìm được (A1) -> chi phí là cận TRÊN."]
    L += ["", "Chi tiết mục: r2_bound_v3.json (gained_items)."]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    main()
