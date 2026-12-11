"""21d (OFFLINE): so sánh GT A′ với GT v3 + chấm lại recall vòng 0 và vòng 1 theo v3 (cùng bộ chấm Q1) + nhãn trượt
vòng 1 theo v3. KHÔNG chạy lab, KHÔNG dùng GT để đổi thư viện.

    python scripts/gt_v3_21d.py [--v3 exports/gt_v3/may-nha] [--round1 D:/round1_src]
        -> exports/gt_v3/compare.{md,json}, exports/gt_v3/recompute.{md,json}

GT v3 = gt_v3_final.json (run1; ổn định + khớp chéo máy kiểm riêng). Khi chấm, GT v3 được bổ sung:
  - neutral: mục v3 không vào mẫu số (auth_only / waf_protected / undetermined / neutral / neutral_unmapped có mẫu)
    -> truyền làm `neutral` của score.recall (fact attacker khớp -> trung tính, như tầng bị loại của A′);
  - routing: bảng định tuyến có đặc quyền từ manifest (R.routing_table, như A′) -> quy tắc alias_origin.
Vòng 0: cùng tập fact attacker và tập verified_unlisted như A′ (p4_recompute_a2: bỏ fact soft404 do lỗi bộ phân loại).
Vòng 1: fact attacker của run vòng 1 (D:/round1_src/<v>/export), như p4_round1_summary (không verified).
"""
import json
import os
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from reconf.lib import score as SC, storage as ST  # noqa: E402
from v2 import generate as gen  # noqa: E402
from v2.gt import build as B, routes as R  # noqa: E402

OUT = os.path.join(ROOT, "exports", "gt_v3")
VARIANTS = ["t01-s1", "t01-s2", "t02-s1", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2"]
INVALID_R1 = {"t02-s1"}
TYPES = SC.TYPES


def _j(p):
    return json.load(open(p, encoding="utf-8"))


def load_v3(base, v):
    d = os.path.join(base, v, "run1")
    gt = _j(os.path.join(d, "gt_v3_final.json"))
    audit = [json.loads(x) for x in open(os.path.join(d, "audit.jsonl"), encoding="utf-8")]
    return gt, audit


def scorer_gt(gt3, m):
    """gt_v3_final -> (gt cho score.recall, danh sach muc trung tinh)."""
    neutral = []
    for r in gt3["neutral"]:
        if not r.get("pattern"):
            continue                                   # mau khong literal: khong khop duoc gi
        route = r["pattern"] if "{" in r["pattern"] else R.normalize_route(r["pattern"])
        neutral.append({"type": "endpoint", "value": B.endpoint_url(r["origin"], route),
                        "attributes": {"origin": r["origin"], "route": route, "tier": r["tier"]}})
    return {**gt3, "routing": R.routing_table(m)}, neutral


def _m(r):
    return {"macro": r["macro"], "micro": r["micro"],
            "per_type": {t: {k: r["per_type"][t][k] for k in ("total", "found", "fp", "recall")} for t in TYPES}}


# ---------------------------------------------------------------- so sanh A' vs v3
def compare(v, gta, gt3, audit3):
    a_by = defaultdict(dict)
    for f in gta["facts"]:
        a_by[f["type"]][f["value"]] = f
    b_by = defaultdict(dict)
    for f in gt3["facts"]:
        b_by[f["type"]][f["value"]] = f
    # endpoint A' "khop" v3 neu mau v3 khop route A' (cung bo chuan hoa/khop cua bo cham)
    probe = {("endpoint", f["value"]): {"attrs": {"origin": f["attributes"]["origin"], "path": f["attributes"]["route"]}}
             for f in a_by["endpoint"].values()}
    hits, _ = SC.match(gt3, probe)
    a_in_v3 = {a for vs in hits["endpoint"].values() for a in vs}
    v3_hit = {g for g, vs in hits["endpoint"].items() if vs}
    aud = defaultdict(list)
    for r in audit3:
        aud[r["origin"]].append(r)
    neu = {(r["origin"], R.normalize_route(r["pattern"]) if r.get("pattern") and "{" not in r["pattern"]
            else r.get("pattern")): r for r in gt3["neutral"]}

    def why_not_v3(f):
        a = f["attributes"]
        o, route = a.get("origin"), a.get("route")
        rx = R.pattern_regex(route)
        for r in aud.get(o, []):
            if r.get("pattern") and (R.pattern_regex(r["pattern"]).match(route) or rx.match(
                    R.normalize_route(r["path"]))):
                return f"v3 {r['tier']}: {r['reason']}"
        n = neu.get((o, route))
        if n:
            return f"v3 {n['tier']}: {n['reason']}"
        return "khong la ung vien v3 (khong co trong R/S/F)"

    nosrc = set(gt3["exposure_status"].get("tag_khong_nguon_chua_ap_dung", []))
    v3_ep = {f["value"] for f in b_by["endpoint"].values()}

    def why_exp(f):
        a = f["attributes"]
        if "#header:" in f["value"]:
            return "header: bang mac dinh D khong sinh (xem v3_header_defaults.yaml)"
        ep = a.get("endpoint")
        key = f"{a.get('rule')}:{ep}"
        if key in nosrc:
            return "tag khong nguon rieng (nhat ky B)"
        if ep in a_in_v3 or ep in v3_ep:
            return "endpoint o GT chinh v3 nhung luat khong thoa (status/serve-index)"
        return "endpoint khong o GT chinh v3"

    out = {}
    for t in TYPES:
        A, Bv = a_by[t], b_by[t]
        if t == "endpoint":
            only_a = [{"value": k, "app": A[k]["attributes"].get("app"), "src": A[k].get("source"),
                       "why": why_not_v3(A[k])} for k in sorted(A) if k not in a_in_v3]
            only_b = [{"value": k, "app": Bv[k]["attributes"].get("app"), "src": Bv[k]["source"],
                       "ref": Bv[k]["attributes"].get("ref")} for k in sorted(Bv) if k not in v3_hit]
        else:
            only_a = [{"value": k, "why": why_exp(A[k]) if t == "exposure" else "khac"} for k in sorted(A) if k not in Bv]
            only_b = [{"value": k, "src": Bv[k]["source"]} for k in sorted(Bv) if k not in A]
        out[t] = {"A2": len(A), "v3": len(Bv), "only_A2": only_a, "only_v3": only_b}
    return out


# ---------------------------------------------------------------- vong 0 / vong 1
def round0_inputs(v, a2run):
    """CHI du lieu DA COMMIT (log tho vong 0 trong build/<v> da bi lab dung GT v3 ghi de -> khong tai lap duoc bo loc
    'gone' du doan soft404 cua A'): fact vong 0 (attacker_facts.json), bo fact attacker_label=soft404 cua obs_<v>.json,
    verified_unlisted tu recompute_a2.json. -> (fdict, verified, gt A' vong 0)."""
    import p4_recompute_offline as RO
    import p4_fp_adjudicate as P
    edir = RO.sources(v)[0]
    facts = _j(os.path.join(edir, "attacker_facts.json"))
    obs = _j(os.path.join(P.OUT, f"obs_{v}.json"))
    att_soft = {(ok, p) for ok, o in obs["origins"].items() for p, lab in o["attacker_label"].items() if lab == "soft404"}
    facts2 = [f for f in facts if not (f["type"] in ("endpoint", "exposure") and
                                       ((f.get("attrs") or {}).get("origin"), (f.get("attrs") or {}).get("path"))
                                       in att_soft)]
    fd = {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in facts2}
    return fd, set(map(tuple, a2run.get("verified_unlisted") or [])), _j(os.path.join(edir, "gt.json")), len(facts) - len(facts2)


def main(argv):
    base = argv[argv.index("--v3") + 1] if "--v3" in argv else os.path.join(OUT, "may-nha")
    r1src = argv[argv.index("--round1") + 1] if "--round1" in argv else "D:/round1_src"
    import p4_diag as PD
    a2 = _j(os.path.join(ROOT, "exports", "p4", "diag", "recompute_a2.json"))["runs"]
    r1sum = _j(os.path.join(ROOT, "exports", "p4", "round1", "summary.json"))["variants"]
    cmp_all, rec = {}, {}
    only = argv[argv.index("--only") + 1].split(",") if "--only" in argv else VARIANTS
    for v in only:
        tid, seed = v.split("-s")
        m = gen.resolve(tid, int(seed))
        gt3, audit3 = load_v3(base, v)
        assert gen.manifest_hash(m) == gt3["manifest_sha256"], v
        import gt_v3_apply as AP                              # audit SAU nhat ky A-E (tang cuoi)
        audit3 = AP.retier(audit3, m, AP.load_inputs()[0])[0]
        gta = _j(os.path.join(ROOT, "exports", "p4", v, "gt.json"))
        cmp_all[v] = compare(v, gta, gt3, audit3)
        g3, neu = scorer_gt(gt3, m)
        fd0, ver0, gt0, nsoft = round0_inputs(v, a2[v])
        r0 = SC.recall(g3, fd0, neutral=neu, verified=ver0)[0]
        r0a = SC.recall({**gt0, "routing": R.routing_table(m)}, fd0, verified=ver0)[0]
        PD.SRC[v] = os.path.join(r1src, v)
        d = PD.load(v)
        r1a = SC.recall(d["gt"], d["fdict"])[0]
        r1v, hits3, _ = SC.recall(g3, d["fdict"], neutral=neu)
        miss = [{"type": t, "value": gv, "app": (f.get("attributes") or {}).get("app"),
                 "route": (f.get("attributes") or {}).get("route"), "reason_v3": (f.get("attributes") or {}).get("reason")}
                for t in TYPES for gv, f in sorted(
                    {x["value"]: x for x in g3["facts"] if x["type"] == t}.items()) if not hits3[t].get(gv)]
        rec[v] = {"valid_round1": v not in INVALID_R1,
                  "round0": {"A2_lower": (a2[v]["A2_lower"] or {}).get("macro"),
                             "A2_upper": (a2[v]["A2_upper"] or {}).get("macro"), "v3": _m(r0),
                             "A2_gt_round0_same_inputs": _m(r0a), "dropped_soft404_facts": nsoft,
                             "note": "xap xi: thieu bo loc 'gone' cua A' (log tho vong 0 da bi ghi de)",
                             "v3_neutral_by_rule": r0.get("neutral_by_rule")},
                  "round1": {"A2": r1sum[v]["round1"]["macro"], "A2_check": r1a["macro"], "v3": _m(r1v),
                             "v3_neutral_by_rule": r1v.get("neutral_by_rule")},
                  "miss_v3_round1": miss,
                  "miss_v3_by_type_app": dict(Counter(f"{x['type']}|{x['app']}" for x in miss))}
        print(v, "r0 A2", rec[v]["round0"]["A2_lower"], rec[v]["round0"]["A2_upper"], "v3", r0["macro"],
              "| r1 A2", rec[v]["round1"]["A2"], "v3", r1v["macro"], flush=True)
    ST.write_json_atomic(os.path.join(OUT, "compare.json"), cmp_all)
    ST.write_json_atomic(os.path.join(OUT, "recompute.json"), rec)
    ST.write_text_atomic(os.path.join(OUT, "compare.md"), render_compare(cmp_all))
    ST.write_text_atomic(os.path.join(OUT, "recompute.md"), render_rec(rec))


def _f(x):
    return "-" if x is None else f"{x:.4f}".replace(".", ",")


def render_compare(c):
    L = ["# 21d — So sánh GT A′ với GT v3 (theo biến thể × loại)", "",
         "Endpoint A′ coi là có trong v3 nếu mẫu route v3 cùng origin khớp route A′ (bộ khớp của bộ chấm). Lý do mục chỉ ở A′ "
         "lấy từ audit v3 (tầng + lý do §2.3) hoặc 'không là ứng viên v3'.", "",
         "| biến thể | loại | A′ | v3 | chỉ A′ | chỉ v3 |", "|---|---|---|---|---|---|"]
    for v, x in c.items():
        for t in TYPES:
            y = x[t]
            L.append(f"| {v} | {t} | {y['A2']} | {y['v3']} | {len(y['only_A2'])} | {len(y['only_v3'])} |")
    L += ["", "## Lý do mục endpoint chỉ ở A′ (gộp 8 biến thể)", "", "| lý do (rút gọn) | số |", "|---|---|"]
    cnt = Counter()
    for x in c.values():
        for it in x["endpoint"]["only_A2"]:
            w = it["why"]
            cnt[w.split(":")[0] + (":" + w.split(":")[1].split("(")[0].strip()[:40] if ":" in w else "")] += 1
    L += [f"| {k} | {n} |" for k, n in cnt.most_common(25)]
    L += ["", "## Lý do mục exposure chỉ ở A′ (gộp)", "", "| lý do | số |", "|---|---|"]
    cnt = Counter(it["why"] for x in c.values() for it in x["exposure"]["only_A2"])
    L += [f"| {k} | {n} |" for k, n in cnt.most_common()]
    L += ["", "## Nguồn mục endpoint chỉ ở v3 (gộp)", "", "| app | nguồn | số |", "|---|---|---|"]
    cnt = Counter((it["app"], it["src"]) for x in c.values() for it in x["endpoint"]["only_v3"])
    L += [f"| {a} | {s} | {n} |" for (a, s), n in cnt.most_common()]
    L += ["", "Chi tiết từng mục: compare.json."]
    return "\n".join(L) + "\n"


def render_rec(r):
    L = ["# 21d — Recall vòng 0 và vòng 1 chấm lại OFFLINE theo GT v3 (cùng bộ chấm), kèm A′", "",
         "**Vòng 0 theo v3 = BẢN XẤP XỈ** (sự cố: exports/gt_v3/incident_round0_logs.md). "
         "Vòng 0: log thô vòng 0 (build/<v>) đã bị lab dựng GT v3 ghi đè → không tái lập bộ lọc 'gone' của A′; vòng 0 "
         "chấm trên dữ liệu ĐÃ COMMIT (fact vòng 0 − fact soft404 theo obs, verified_unlisted như A′), báo cả GT A′ vòng 0 "
         "trên CÙNG đầu vào đó để so cùng điều kiện. Cột A′ (dưới..trên) là số đã báo trước (đầu vào đầy đủ).", "",
         "| biến thể | vòng 0 A′ (dưới..trên, đã báo) | vòng 0 A′ cùng đầu vào | vòng 0 v3 | vòng 1 A′ | vòng 1 v3 | đạt 0,85 (v3, vòng 1) |",
         "|---|---|---|---|---|---|---|"]
    for v, x in r.items():
        tag = "" if x["valid_round1"] else " (không hợp lệ, tk)"
        L.append(f"| {v} | {_f(x['round0']['A2_lower'])}..{_f(x['round0']['A2_upper'])} | "
                 f"{_f(x['round0']['A2_gt_round0_same_inputs']['macro'])} | {_f(x['round0']['v3']['macro'])} | "
                 f"{_f(x['round1']['A2'])}{tag} | {_f(x['round1']['v3']['macro'])} | "
                 f"{'đạt' if (x['round1']['v3']['macro'] or 0) >= 0.85 else 'chưa'} |")
    L += ["", "## Recall vòng 1 theo loại (v3)", "", "| biến thể | " + " | ".join(TYPES) + " |",
          "|---|" + "---|" * len(TYPES)]
    for v, x in r.items():
        p = x["round1"]["v3"]["per_type"]
        L.append(f"| {v} | " + " | ".join(f"{p[t]['found']}/{p[t]['total']}" for t in TYPES) + " |")
    L += ["", "## Mục trượt vòng 1 theo v3 (loại|app → số), cho thiết kế vòng 2", ""]
    for v, x in r.items():
        L.append(f"- {v}: " + ", ".join(f"{k}={n}" for k, n in sorted(x["miss_v3_by_type_app"].items())))
    L += ["", "Danh sách mục trượt: recompute.json (miss_v3_round1)."]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    main(sys.argv[1:])
