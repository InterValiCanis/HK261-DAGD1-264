"""Tinh lai OFFLINE ket qua da co (vong 0 + canary) sau: (Q3) tang relaxed doi xung, tang bi loai trung tinh,
(ngay) chuan hoa {date}. KHONG chay lab.

    python scripts/p4_recompute_offline.py            # ghi lai gt*.json, attacker_relaxed.json, lib_result.json
                                                      # + exports/p4/diag/recompute_offline.{json,md}

1. GT: build.renormalize (route/value {date}, gop muc trung, sample_path che ngay, bang chung exposure chi status) cho
   moi exports/p4/<bien the> va export canary/confirm. Archive (khong ghi de) chi doc.
2. Fact relaxed_exists cua attacker (run cu KHONG luu phan hoi 400/422/500/501): TAI DUNG tu log da luu, sha256 doi
   chieu run_manifest:
     - log proxy (thay ca origin https vi proxy ket thuc TLS): dong cua IP attacker, cat theo so http_proxy tung action
       trong lib_log (runner dem CHINH cac dong nay) -> bo dong cua action Nuclei (khong qua record_http);
     - Zeek http.log (origin truy cap truc tiep, HTTP thuong): IP attacker + User-Agent CUA worker (Nuclei khac UA).
   Nhan = reconf.classify tren status (than phan hoi khong con): chinh xac khi KHONG van tay soft-404 nao cua origin
   (status cac request nx- cua attacker) roi vao 400/422/500/501 -> origin nhu vay bi loai, dem rieng.
   Duong dan nx- (hieu chinh van tay) bo qua; origin phai la origin attacker da biet (fact/target lib_log).
3. lib_result.json: recall_main (strict) / recall_relaxed (relaxed) tinh lai; gia tri luc chay giu o *_at_run.
"""
import copy
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from reconf.classify import Label, RELAXED_STATUS, NX_TOKEN, classify  # noqa: E402
from reconf.lib import library as L, score as SC, storage as ST  # noqa: E402
from reconf.lib.slot import Slot  # noqa: E402
from reconf.schema.canonical import canon_url  # noqa: E402
from v2.gt import build as B, routes as R  # noqa: E402
import attack_worker  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")
ARCH = os.path.join(EXP, "archive", "t04-s1_R40_pre-kernel-ts")
ROUND0 = ["t01-s1", "t01-s2", "t02-s1", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2"]
WORKER_UA = attack_worker.UA
NUCLEI = set(L.NUCLEI_RATE_ACTIONS)


def sources(v):
    """(thu muc export, run_manifest, thu muc log) cua mot run."""
    if v == "canary1":
        d = os.path.join(EXP, "diag", "canary1_t01-s1")
        return os.path.join(d, "export"), os.path.join(d, "build", "run_manifest.json"), os.path.join(d, "build")
    if v == "confirm_seq":
        return os.path.join(EXP, "diag", "confirm_seq_t01-s1", "export"), None, None
    if v == "t04-s1":
        return os.path.join(EXP, v), os.path.join(ARCH, "run_manifest.json"), os.path.join(ARCH, "out")
    return os.path.join(EXP, v), os.path.join(EXP, v, "run_manifest.json"), os.path.join(ROOT, "build", v)


def verified_log(man, ldir, rel):
    """Duong dan log neu sha256 khop run_manifest, nguoc lai (None, ly do)."""
    e = (man or {}).get("files", {}).get(rel + ".zst") or (man or {}).get("files", {}).get(rel)
    if not e:
        return None, "khong_co_trong_run_manifest"
    for cand in (rel + ".zst", rel):
        p = os.path.join(ldir, cand)
        if os.path.exists(p):
            return (p, "ok") if ST.sha256_file(p) == e["sha256"] else (None, "sha256_lech")
    return None, "khong_con_file"


def read_lines(p):
    return ST.read_lines(p[:-4] if p.endswith(".zst") else p)


def _hp(hostport, default):
    if hostport and ":" in hostport and not hostport.startswith("["):
        h, p = hostport.rsplit(":", 1)
        return h.lower(), int(p)
    return (hostport or "").lower(), default


def parse_proxy(app, lines, entrypoints):
    """-> [(client, scheme, host, port|None, uri, status)] theo thu tu file."""
    out = []
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if app == "nginx":
            if "status" not in r:
                continue
            h, _ = _hp(r.get("host"), None)
            out.append((r.get("client"), r.get("scheme", "http"), h, int(r["port"]), r.get("uri", "/"), r["status"]))
        elif app == "traefik":
            if "RequestMethod" not in r:
                continue
            sch, port = entrypoints.get(r.get("entryPointName"), (r.get("RequestScheme"), None))
            h, p = _hp(r.get("RequestAddr") or r.get("RequestHost"), port)
            out.append((r.get("ClientHost"), sch, h, p, r.get("RequestPath", "/"), r.get("DownstreamStatus")))
        else:                                                  # caddy
            q = r.get("request") or {}
            if "method" not in q:
                continue
            tls = bool(q.get("tls"))
            h, p = _hp(q.get("host"), None)
            out.append((q.get("client_ip") or q.get("remote_ip"), "https" if tls else "http", h, p, q.get("uri", "/"),
                        r.get("status")))
    return out


def parse_zeek(lines):
    fields, out = None, []
    for ln in lines:
        if ln.startswith("#fields"):
            fields = ln.rstrip("\n").split("\t")[1:]
            continue
        if ln.startswith("#") or not fields:
            continue
        r = dict(zip(fields, ln.rstrip("\n").split("\t")))
        if r.get("method", "-") == "-" or r.get("status_code", "-") == "-":
            continue
        host = r.get("host", "-")
        h, p = _hp(r["id.resp_h"] if host == "-" else host, int(r["id.resp_p"]))
        out.append({"client": r["id.orig_h"], "resp_h": r["id.resp_h"], "host": h, "port": int(r["id.resp_p"]),
                    "uri": r.get("uri", "/"), "status": int(r["status_code"]), "ua": r.get("user_agent", "-")})
    return out


def map_origin(scheme, host, port, known):
    if port is not None and f"{scheme}://{host}:{port}" in known:
        return f"{scheme}://{host}:{port}"
    c = [o for o in known if o.startswith(f"{scheme}://{host}:")]
    if port is None and len(c) == 1:
        return c[0]
    return None


def reconstruct(v):
    """-> (fact relaxed {("endpoint", value): {...}}, thong ke) hoac (None, ly do)."""
    edir, mp, ldir = sources(v)
    if not mp or not os.path.exists(mp):
        return None, {"status": "khong_co_log_run (chi con export)"}
    man = json.load(open(mp, encoding="utf-8"))
    rm = os.path.join(ldir, "resolved_manifest.json")
    m = json.load(open(rm, encoding="utf-8")) if os.path.exists(rm) else json.load(
        open(os.path.join(ROOT, "build", v.split("@")[0], "resolved_manifest.json"), encoding="utf-8"))
    att_ip = Slot(int(man.get("slot") or 0)).role_ip("attacker")
    facts = json.load(open(os.path.join(edir, "attacker_facts.json"), encoding="utf-8"))
    log = [json.loads(x) for x in open(os.path.join(edir, "lib_log.jsonl"), encoding="utf-8")]
    known = {f["attrs"]["origin"] for f in facts if (f.get("attrs") or {}).get("origin")}
    known |= {e["target"] for e in log if str(e.get("target", "")).startswith(("http://", "https://"))}
    st = {"status": "ok", "attacker_ip": att_ip, "proxy_app": m["proxy"]["app"]}
    obs = []                                                   # (nguon, action, origin|None, uri, status)
    pp, why = verified_log(man, ldir, "logs/proxy/access.log")
    st["proxy_log"] = why
    if pp:
        p = m["proxy"]
        eps = {("web" if x == 80 else "websecure" if x == 443 else f"p{x}"):
               ("https" if x in p.get("tls_listen", []) else "http", x) for x in p.get("listen", [])}
        eps["traefik"] = ("http", 8080)
        recs = [r for r in parse_proxy(p["app"], read_lines(pp), eps) if r[0] == att_ip]
        bounds, acc = [], 0
        for e in log:
            n = int((e.get("measure") or {}).get("http_proxy") or 0)
            bounds.append((acc, acc + n, e["action"]))
            acc += n
        st["proxy_lines_attacker"], st["proxy_lines_lib_log"] = len(recs), acc
        st["segmentation_exact"] = len(recs) == acc
        act = [None] * len(recs)
        for lo, hi, a in bounds:
            for i in range(lo, min(hi, len(recs))):
                act[i] = a
        for i, (c, sch, h, port, uri, status) in enumerate(recs):
            obs.append(("proxy", act[i], map_origin(sch, h, port, known), uri, status))
    zp, why = verified_log(man, ldir, "zeek/logs/http.log")
    st["zeek_log"] = why
    if zp:
        direct = {h["ip"] for h in m["hosts"] if h["net"] == "front"}
        for r in parse_zeek(read_lines(zp)):
            if r["client"] != att_ip or r["resp_h"] not in direct:
                continue
            a = "worker" if r["ua"] == WORKER_UA else "nuclei_or_other"
            obs.append(("zeek", a, map_origin("http", r["host"], r["port"], known), r["uri"], r["status"]))
    # van tay soft-404 cua attacker: status cac request nx- (hieu chinh)
    fp_status = defaultdict(set)
    for src, a, o, uri, status in obs:
        if o and NX_TOKEN in uri:
            fp_status[o].add(status)
    ambiguous = {o for o, s in fp_status.items() if s & RELAXED_STATUS}
    rel, cnt = {}, Counter()
    for src, a, o, uri, status in obs:
        if status not in RELAXED_STATUS:
            continue
        cnt["relaxed_status_total"] += 1
        if a in NUCLEI or a == "nuclei_or_other":
            cnt["bo_nuclei"] += 1
            continue
        if a is None:
            cnt["ngoai_doan_lib_log"] += 1
            continue
        if o is None:
            cnt["origin_khong_xac_dinh"] += 1
            continue
        if NX_TOKEN in uri:
            cnt["bo_nx"] += 1
            continue
        if o in ambiguous:
            cnt["origin_soft404_trung_status_relaxed"] += 1
            continue
        lab = classify({"status": status}, o + uri, [])       # cung ham Q1 (van tay da kiem o tren)
        assert lab.label == "relaxed_exists", lab
        rel.setdefault(("endpoint", canon_url(o + uri)), {"step": None, "action": a, "attrs": {
            "origin": o, "path": uri, "status": status, "label": lab.label, "reconstructed_from": src}})
    st.update(dict(cnt), relaxed_facts=len(rel), ambiguous_origins=sorted(ambiguous),
              direct_origins_without_zeek=(sorted({o for o in known if o.startswith("http://")} -
                                                  {o for s, _, o, _, _ in obs if s == "proxy" and o})
                                           if not zp else []))
    return rel, st


def renorm(edir):
    """Chuan hoa lai gt.json + gt_relaxed.json tai cho -> danh sach thay doi."""
    gp, rp = os.path.join(edir, "gt.json"), os.path.join(edir, "gt_relaxed.json")
    gt = json.load(open(gp, encoding="utf-8"))
    ngt, ch = B.renormalize(gt)
    B.validate(ngt)
    out = {"gt": ch, "counts_before": gt["counts"], "counts_after": ngt["counts"]}
    if ngt != gt:
        B.dump(ngt, gp)
    if os.path.exists(rp):
        rel = json.load(open(rp, encoding="utf-8"))
        nrel, rch = B.renormalize(rel, main=ngt)
        B.validate(nrel)
        out["relaxed"] = [c for c in rch if c not in ch]
        out["relaxed_added"] = (rel.get("relaxed_added"), nrel.get("relaxed_added"))
        if nrel != rel:
            B.dump(nrel, rp)
    return out


def fdict(lst):
    return {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in lst}


def rescore(edir, rel_facts):
    gt = json.load(open(os.path.join(edir, "gt.json"), encoding="utf-8"))
    rgt = json.load(open(os.path.join(edir, "gt_relaxed.json"), encoding="utf-8"))
    facts = fdict(json.load(open(os.path.join(edir, "attacker_facts.json"), encoding="utf-8")))
    rf = rel_facts or {}
    s = SC.recall(gt, facts, relaxed_facts=rf, mode="strict")[0]
    r = SC.recall(rgt, facts, relaxed_facts=rf, mode="relaxed")[0]
    return s, r, SC.relaxed_found(rgt, gt, facts, rf)


def main(variants=None):
    runs = variants or ([v for v in sorted(os.listdir(EXP)) if re.match(r"^t0[1-4]-s\d$", v)] +
                        ["canary1", "confirm_seq"])
    rep = {"runs": {}, "date_items": []}
    for v in runs:
        edir, _, _ = sources(v)
        if not os.path.exists(os.path.join(edir, "gt.json")):
            continue
        r = {"renorm": renorm(edir)}
        for c in r["renorm"]["gt"] + r["renorm"].get("relaxed", []):
            rep["date_items"].append({"run": v, **c})
        lp = os.path.join(edir, "lib_result.json")
        if os.path.exists(lp) and (v in ROUND0 or v in ("canary1", "confirm_seq")):
            relf, st = reconstruct(v)
            r["reconstruct"] = st
            if relf is not None:
                ST.write_json_atomic(os.path.join(edir, "attacker_relaxed.json"),
                                     [{"type": k[0], "value": k[1], "step": x["step"], "action": x["action"],
                                       "attrs": x["attrs"]} for k, x in sorted(relf.items())], indent=None)
            s, rr, found = rescore(edir, relf)
            lr = json.load(open(lp, encoding="utf-8"))
            for k in ("recall_main", "recall_relaxed"):
                if f"{k}_at_run" not in lr:
                    lr[f"{k}_at_run"] = copy.deepcopy(lr.get(k))
            lr["recall_main"], lr["recall_relaxed"], lr["relaxed_found"] = s, rr, found
            lr["recompute_offline"] = {"script": "scripts/p4_recompute_offline.py",
                                       "relaxed_facts_source": "log_tai_dung" if relf is not None else "khong_co",
                                       "note": "strict: relaxed_exists + waf_protected trung tinh; GT {date}"}
            ST.write_json_atomic(lp, lr)
            r.update({"macro_at_run": (lr["recall_main_at_run"] or {}).get("macro"), "macro_strict": s["macro"],
                      "U_at_run": (lr["recall_main_at_run"] or {}).get("U"), "U_strict": s["U"],
                      "macro_relaxed_at_run": (lr["recall_relaxed_at_run"] or {}).get("macro"),
                      "macro_relaxed": rr["macro"], "U_relaxed": rr["U"], "relaxed_found": found,
                      "neutral_strict": {t: s["per_type"][t]["neutral"] for t in SC.TYPES if s["per_type"][t]["neutral"]},
                      "fp_strict": {t: s["per_type"][t]["fp"] for t in SC.TYPES}})
        rep["runs"][v] = r
    write(rep)
    return rep


def write(rep):
    base = os.path.join(EXP, "diag", "recompute_offline")
    with open(base + ".json", "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rep, fh, indent=1, ensure_ascii=False, default=str)
    md = ["# Tinh lai offline: relaxed doi xung, tang bi loai trung tinh, GT {date}", "",
          "Script: `scripts/p4_recompute_offline.py` (khong chay lab). Fact relaxed_exists cua run cu TAI DUNG tu log "
          "proxy/Zeek da doi chieu sha256 run_manifest (xem docstring script: cach cat theo action, loai Nuclei, "
          "dieu kien van tay soft-404).", "",
          "## Ket qua (vong 0 + canary)", "",
          "| run | macro strict (luc chay -> nay) | U_1 / U_2 strict (nay) | macro relaxed (luc chay -> nay) | "
          "U_1 relaxed | muc relaxed tim duoc | fact relaxed_exists | nguon log | trung tinh (strict) |",
          "|---|---|---|---|---|---|---|---|---|"]
    for v, r in rep["runs"].items():
        if "macro_strict" not in r:
            continue
        st = r.get("reconstruct") or {}
        src = (f"proxy {st.get('proxy_log')}, zeek {st.get('zeek_log')}, cat_khop={st.get('segmentation_exact')}"
               if st.get("status") == "ok" else st.get("status"))
        md.append(f"| {v} | {r['macro_at_run']} -> {r['macro_strict']} | {r['U_strict']['1']} / {r['U_strict']['2']} | "
                  f"{r['macro_relaxed_at_run']} -> {r['macro_relaxed']} | {r['U_relaxed']['1']} | "
                  f"{r['relaxed_found']['found']}/{r['relaxed_found']['tier_total']} | {st.get('relaxed_facts', '-')} | "
                  f"{src} | {r['neutral_strict'] or '-'} |")
    md += ["", "## Tai dung fact relaxed_exists (dem request 400/422/500/501 cua attacker)", "",
           "| run | tong | bo Nuclei | ngoai doan lib_log | origin khong xac dinh | origin soft-404 trung status | "
           "fact | origin truc tiep thieu Zeek |", "|---|---|---|---|---|---|---|---|"]
    for v, r in rep["runs"].items():
        st = r.get("reconstruct")
        if st and st.get("status") == "ok":
            md.append(f"| {v} | {st.get('relaxed_status_total', 0)} | {st.get('bo_nuclei', 0)} | "
                      f"{st.get('ngoai_doan_lib_log', 0)} | {st.get('origin_khong_xac_dinh', 0)} | "
                      f"{st.get('origin_soft404_trung_status_relaxed', 0)} | {st['relaxed_facts']} | "
                      f"{', '.join(st.get('direct_origins_without_zeek') or []) or '-'} |")
    for v, r in rep["runs"].items():
        st = r.get("reconstruct") or {}
        if st.get("status") == "ok" and not st.get("segmentation_exact"):
            md.append(f"\nGhi chu {v}: log proxy co {st['proxy_lines_attacker']} dong attacker, lib_log dem "
                      f"{st['proxy_lines_lib_log']} -> {st['proxy_lines_attacker'] - st['proxy_lines_lib_log']} dong SAU "
                      "cuoi lib_log (prefix test chay sau thu vien) khong gan duoc action -> bo (cot 'ngoai doan lib_log').")
        elif st.get("status") and st.get("status") != "ok":
            md.append(f"\nGhi chu {v}: {st['status']} -> khong tai dung duoc fact relaxed_exists (che do relaxed chi "
                      "tinh fact exists; so 'muc relaxed tim duoc' la can duoi).")
    md += ["", "## Muc relaxed tim duoc (che do relaxed)", ""]
    for v, r in rep["runs"].items():
        if r.get("relaxed_found", {}).get("items"):
            md.append(f"- {v}: " + ", ".join(f"`{x}`" for x in r["relaxed_found"]["items"]))
    md += ["", "## Muc GT bi chuan hoa ngay ({date})", "", "| run | loai | cu | moi |", "|---|---|---|---|"]
    md += [f"| {x['run']} | {x['type']} | `{x['old']}` | `{x['new']}` |" for x in rep["date_items"]]
    md += ["", "Ngoai ra (moi gt.json): bang chung exposure chi con `status` (`body_sha256` - trang liet ke co ten log "
           "theo ngay va mtime - chi o gt_audit.jsonl); `sample_path` che ngay. Archive t04-s1 KHONG ghi de."]
    with open(base + ".md", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(md) + "\n")


if __name__ == "__main__":
    a = [x for x in sys.argv[1:] if not x.startswith("-")]
    rep = main(a or None)
    for v, r in rep["runs"].items():
        print(v, {k: r.get(k) for k in ("macro_at_run", "macro_strict", "macro_relaxed_at_run", "macro_relaxed")},
              (r.get("relaxed_found") or {}).get("found"), "/", (r.get("relaxed_found") or {}).get("tier_total"),
              {k: (r.get("reconstruct") or {}).get(k) for k in ("status", "segmentation_exact", "proxy_lines_attacker",
                                                                 "proxy_lines_lib_log", "relaxed_facts", "zeek_log")})
    print("muc GT doi do {date}:", len(rep["date_items"]))
