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
  Kho: juice (/), prom (/assets/), tr + tr_html (/dashboard/), grafana_build (/public/build/), wp_includes
  (/wp-includes/), ghost_frontend. KHÔNG dùng wp_admin (sau đăng nhập). minio/phpmyadmin/adminer: không có kho.
GT v3 chỉ dùng để CHẤM (không vào bộ trích).
"""
import argparse
import importlib.util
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
        out[app] = {"paths": {R.normalize_route(p) for p in paths},
                    "params": {R.normalize_route(b + "/1" + t) for b, t in params}}
        nfiles[app] = n
    return out, nfiles


def bound(v, rec, gt, m, emitted, sweep_ports):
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
        if not e:
            groups[f"no_corpus:{x['app']}"] += 1
            continue
        rx = R.pattern_regex(x["route"])
        if any(rx.match(p) for p in e["paths"]):
            gained.add(("endpoint", x["value"]))
            groups[f"js_v2_path:{x['app']}"] += 1
        elif "{" in x["route"] and any(rx.match(p) for p in e["params"]):
            gained.add(("endpoint", x["value"]))
            groups[f"js_v2_param:{x['app']}"] += 1
        else:
            groups[f"not_emitted:{x['app']}"] += 1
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


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--assets", required=True)
    ap.add_argument("--r2", default="D:/wt_round2_prep")
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    a = ap.parse_args(argv)
    aw, sweep = load_r2(a.r2)
    emitted, nfiles = emitted_by_app(aw, a.assets)
    rec = json.load(open(os.path.join(ROOT, "exports", "gt_v3", "recompute.json"), encoding="utf-8"))
    res = {"r2_commit": os.popen(f'git -C "{a.r2}" rev-parse --short HEAD').read().strip(), "sweep_ports": sweep,
           "corpus_files": nfiles, "emitted_counts": {k: {"paths": len(v["paths"]), "params": len(v["params"])}
                                                     for k, v in emitted.items()}, "variants": {}}
    for v in VALID + REF:
        tid, seed = v.split("-s")
        m = gen.resolve(tid, int(seed))
        gt = json.load(open(os.path.join(a.v3, v, "run1", "gt_v3_final.json"), encoding="utf-8"))
        res["variants"][v] = dict(bound(v, rec[v], gt, m, emitted, sweep), valid=v in VALID)
        x = res["variants"][v]
        print(v, x["round1_v3"], "->", x["upper_r2_v3"], "gained", x["gained"], flush=True)
    ST.write_json_atomic(OUT + ".json", res)
    ST.write_text_atomic(OUT + ".md", render(res))


def _f(x):
    return f"{x:.4f}".replace(".", ",")


def render(res):
    L = ["# Cận trên vòng 2 theo GT v3 (OFFLINE, lạc quan) — QUYẾT ĐỊNH RESULT 21 mục 4", "",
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
    L += ["", "Chi tiết mục: r2_bound_v3.json (gained_items)."]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    main()
