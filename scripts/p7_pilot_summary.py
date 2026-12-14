"""TASK 30a: chấm pilot P7 theo GT v3 (offline, KHÔNG chạy lab, KHÔNG đổi bộ chấm/baseline/ngưỡng).

    python scripts/p7_pilot_summary.py --src D:/wt_pkg_home --src D:/wt_pkg_azure \
        --sensor-root D:/wt_round2_prep --sensor-root D:/pilot_azure_full
        -> exports/p7/pilot_summary.{md,json} + exports/p7/figs/{recall_budget,pareto_<sensor>}.pdf

--src          : gốc chứa exports/p7/runs/<v>/<chính sách>/ (nhánh results/*-pilot-*) + build/<b>/logs/proxy
--sensor-root  : gốc chứa build/<b>/{suricata,zeek}/logs/*.zst của chính run đó (máy chạy)
Mẫu số độ phủ thư viện: exports/p7/ustar.json (U*(∞) = hợp mọi lần gọi vòng 2; t03: log gốc và log AIMD).

Định nghĩa (ghi lại trong md):
- recall: score.recall(GT v3 chấm được, fact attacker) như 21d/30b; macro theo K_eff, U1 = U_alpha=1.
- precision/F1 theo loại: CHỈ khi phép khớp của loại đó là song ánh trên các cặp khớp (mỗi mục GT khớp đúng 1 fact và
  mỗi fact khớp đúng 1 mục GT) -> TP, FP, FN cùng đơn vị. Ngược lại NA + lý do (nhiều-một), không ghép P phía dự đoán với R
  phía GT.
- chính sách tiền tố (best_fixed_dev, fixed_all, passive_only, workflow_reproduced: 1 run, B = 10000): giá trị tại B =
  phủ của tiền tố các lần gọi có spent_after <= B (cắt từ log, không chạy lại).
- chi phí: request = spent (đơn vị Gateway); byte gửi/nhận = Zeek conn.log orig_bytes/resp_bytes của IP attacker.
- trùng lặp: dòng access log proxy của attacker có (method, host, path) đã gặp; chỉ HTTP qua proxy.
- request không sinh fact mới: tổng actual của lần gọi ok có new_facts rỗng / tổng actual (đơn vị lần gọi).
- thời gian: cộng dồn issue+measure+decide+apply+env_retry theo lần gọi (không gồm dựng lab).
"""
import argparse
from urllib.parse import urlsplit
import glob
import io
import json
import os
import random
import statistics
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from reconf.lib import score as SC, runner as RN  # noqa: E402
from v2 import generate as gen  # noqa: E402
import gt_v3_21d as D21  # noqa: E402

VARIANTS = ["t01-s1", "t01-s2", "t02-s1", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2"]
B_GRID = [1000, 2500, 5000, 10000]
FILL = ["oracle_fixed", "best_fixed_dev_fill", "greedy_static", "dp_privileged", "eps_greedy", "ucb",
        "linucb_cost_only", "random_fill"]
PREFIX = ["best_fixed_dev", "fixed_all", "workflow_reproduced", "passive_only"]
POLICIES = FILL + PREFIX
SENSORS = ["suricata", "zeek", "crs"]
TYPES = SC.TYPES
OUT = os.path.join(ROOT, "exports", "p7")
EXPECTED_DIRS = len(FILL) * len(B_GRID) + len(PREFIX)          # 36 / biến thể


def _j(p):
    return json.load(open(p, encoding="utf-8"))


def _rows(p):
    return [json.loads(x) for x in open(p, encoding="utf-8") if x.strip()]


def _zlines(p):
    import zstandard
    if not p or not os.path.exists(p):
        return None
    return io.TextIOWrapper(zstandard.ZstdDecompressor().stream_reader(open(p, "rb")), encoding="utf-8",
                            errors="replace")


def _zeek(p):
    rd = _zlines(p)
    if rd is None:
        return None
    fields, out = None, []
    for ln in rd:
        ln = ln.rstrip("\n")
        if ln.startswith("#fields"):
            fields = ln.split("\t")[1:]
        elif ln and not ln.startswith("#") and fields:
            out.append(dict(zip(fields, ln.split("\t"))))
    return out


def _find(roots, rel):
    for r in roots:
        p = os.path.join(r, rel)
        if os.path.exists(p):
            return p
    return None


def _unslot(slot):
    if not slot:
        return lambda x: x
    from reconf.lib.slot import Slot
    return Slot(slot).unmap_ip


# ---------------------------------------------------------------- một run
def score_run(d, v, gtc, srcs, sroots):
    run, man = _j(os.path.join(d, "run.json")), _j(os.path.join(d, "run_manifest.json"))
    L = run.get("library") or {}
    slot = int(man.get("slot") or run.get("slot") or 0)
    RN.configure(slot)
    att_ip = RN.ATTACKER_IP
    um = _unslot(slot)
    g3, neu = gtc[v]
    facts = _j(os.path.join(d, "attacker_facts.json"))
    fd = {(f["type"], um(f["value"])): {"attrs": f.get("attrs") or {}} for f in facts}
    r, hits, by_type = SC.recall(g3, fd, neutral=neu)
    totals = {t: len(by_type[t]) for t in TYPES}
    eff = [t for t in TYPES if totals[t]]
    w = {(t, g): 1.0 / (len(eff) * totals[t]) for t in eff for g in by_type[t]}
    cover = defaultdict(set)
    for t in TYPES:
        for g, vs in hits[t].items():
            for val in vs:
                cover[(t, val)].add((t, g))
    per_type = {}
    for t in TYPES:
        p = r["per_type"][t]
        cnt = Counter(a for vs in hits[t].values() for a in vs)
        bij = all(len(vs) <= 1 for vs in hits[t].values()) and all(c == 1 for c in cnt.values())
        x = {"GT": p["total"], "found": p["found"], "n_facts": p.get("n_facts"), "fp": p.get("fp"),
             "neutral": p.get("neutral", 0), "recall": p["recall"], "matched_facts": len(cnt)}
        if not p["total"]:
            x.update(precision=None, f1=None, pf_na="GT rỗng (loại không vào K_eff)")
        elif not bij:
            x.update(precision=None, f1=None, pf_na=f"khớp nhiều-một: {p['found']} mục GT <-> {len(cnt)} fact")
        else:
            tp, fp, fn = p["found"], p.get("fp") or 0, p["total"] - p["found"]
            pr = tp / (tp + fp) if tp + fp else None
            rc = tp / (tp + fn)
            x.update(TP=tp, FP=fp, FN=fn, precision=None if pr is None else round(pr, 4),
                     f1=None if pr is None or pr + rc == 0 else round(2 * pr * rc / (pr + rc), 4),
                     pf_na=None if pr is not None else "không có fact dự đoán")
        # 34d (notes/rules_34b_34d.md): khớp một-một — gộp fact cùng khớp 1 mục GT thành 1 TP, phần dư = trùng
        if p["total"]:
            tp, fp = p["found"], p.get("fp") or 0
            pr = tp / (tp + fp) if tp + fp else None
            rc = tp / p["total"]
            x.update(TP_11=tp, FP_11=fp, dup_11=max(0, len(cnt) - tp),
                     precision_11=None if pr is None else round(pr, 4),
                     f1_11=None if pr is None or pr + rc == 0 else round(2 * pr * rc / (pr + rc), 4))
        per_type[t] = x
    # tiến trình theo lần gọi
    log = _rows(os.path.join(d, "policy_log.jsonl"))
    got, curve, tsum = set(), [], 0.0
    act_tot = act_nonew = 0
    ttff = ttfgt = None
    dec, env_fault, env_retry, tdown = Counter(), 0, 0, 0
    for row in log:
        dec[row.get("decision")] += 1
        if row.get("decision") != "ok":
            curve.append((None, round(tsum, 2), None, None, False, None))
            continue
        tm = row.get("timing") or {}
        tsum += sum(float(tm.get(k) or 0) for k in ("issue_s", "measure_s", "decide_s", "apply_s", "env_retry_s"))
        a = int(row.get("actual") or 0)
        act_tot += a
        nf = row.get("new_facts") or []
        if not nf:
            act_nonew += a
        env_fault += bool(row.get("env_fault"))
        env_retry += int(row.get("env_retry_cost") or 0)
        tdown += bool(row.get("target_down"))
        for t, val in row.get("observed_facts") or []:
            got |= cover.get((t, um(val)), set())
        sp = int(row.get("spent_after") or 0)
        mac = sum(w[i] for i in got if i in w)
        need = sp - a + int(row.get("c_max") or 0)          # Gateway: C_trước + c_max <= B
        curve.append((sp, round(tsum, 2), round(mac, 6), need, True, sum(1 for i in got if i in w)))
        if nf and ttff is None:
            ttff = {"s": round(tsum, 2), "spent": sp, "action": row.get("action")}
        if mac > 0 and ttfgt is None:
            ttfgt = {"s": round(tsum, 2), "spent": sp, "action": row.get("action")}
    okc = [c for c in curve if c[4]]
    curve_final = okc[-1][2] if okc else 0.0
    kchk = None
    if L.get("behavior") == "prefix" and L.get("cuts"):
        kchk = {str(B): (prefix_k(curve, B), (L["cuts"].get(str(B)) or {}).get("k")) for B in B_GRID}
    # proxy: trùng lặp + mã phản hồi
    bdir = run.get("build_dir") or ""
    prox = _find(srcs, os.path.join(bdir, "logs", "proxy", "access.log.zst"))
    px = None
    if prox:
        n, seen, dup, st = 0, set(), 0, Counter()
        pmap = defaultdict(list)
        for ln in _zlines(prox):
            if RN._client_of(ln) != att_ip:
                continue
            q = json.loads(ln)
            rq = q.get("request") or {}
            key = (q.get("RequestMethod") or rq.get("method") or q.get("method"),
                   q.get("RequestHost") or rq.get("host") or q.get("host"),
                   q.get("RequestPath") or rq.get("uri") or q.get("uri"))
            n += 1
            if key[1] and key[2]:
                pth = str(key[2]).split("?", 1)[0]
                pmap[(str(key[1]).rsplit(":", 1)[0] if str(key[1]).count(":") == 1 else str(key[1]), pth)].append(s_code(q))
            dup += key in seen
            seen.add(key)
            s = q.get("DownstreamStatus") or q.get("status")
            s = int(s) if str(s).isdigit() else None
            st["403" if s == 403 else "429" if s == 429 else "4xx_khac" if s and 400 <= s < 500 else
               "5xx" if s and s >= 500 else "2xx_3xx" if s else "khong_ro"] += 1
        px = {"n": n, "dup": dup, "dup_ratio": round(dup / n, 4) if n else None, "status": dict(st)}
    states = evidence_states(facts, um, g3, neu, pmap if prox else None)
    # cảm biến
    sens = {"suricata": None, "zeek": None, "crs": None}
    alert_ts = {}
    eve = _zlines(_find(sroots, os.path.join(bdir, "suricata", "logs", "eve.json.zst")))
    if eve is not None:
        c, grp = Counter(), Counter()
        alert_ts = {"suricata": [], "suricata_range": [], "suricata_etgpl": []}
        for ln in eve:
            try:
                q = json.loads(ln)
            except ValueError:
                continue
            if q.get("event_type") == "alert" and RN.alert_role(q) == "attacker":
                al = q.get("alert") or {}
                c[f"{al.get('signature_id')}|{al.get('severity')}|{al.get('signature')}"] += 1
                g = sid_group(al.get("signature_id"))
                grp[g] += 1
                ts = _eve_ts(q.get("timestamp"))
                alert_ts["suricata"].append(ts)
                alert_ts[f"suricata_{g}"].append(ts)
        sens["suricata"] = {"total": sum(c.values()), "by_rule": dict(c), "by_group": dict(grp),
                            "check_run_json": run.get("sensor_alerts_policy")}
    zd = os.path.join(bdir, "zeek", "logs")
    zc = _zeek(_find(sroots, os.path.join(zd, "conn.log.zst")))
    if zc is not None:
        nt = _zeek(_find(sroots, os.path.join(zd, "notice.log.zst"))) or []
        mine_nt = [x for x in nt if att_ip in (x.get("src"), x.get("id.orig_h"))]
        c = Counter(f"{x.get('note')}|NA" for x in mine_nt)
        alert_ts["zeek"] = [float(x["ts"]) for x in mine_nt]
        wd = _zeek(_find(sroots, os.path.join(zd, "weird.log.zst"))) or []
        sens["zeek"] = {"total": sum(c.values()), "by_rule": dict(c),
                        "weird_info": dict(Counter(x.get("name") for x in wd if x.get("id.orig_h") == att_ip))}
    cuts = None
    if L.get("behavior") == "prefix":
        if zc is None or eve is None:
            cuts = {"na": "thiếu conn.log Zeek hoặc eve.json Suricata của run"}
        else:
            def _fl(x):
                try:
                    return float(x)
                except (TypeError, ValueError):
                    return 0.0
            conns = [(float(x["ts"]), float(x["ts"]) + _fl(x.get("duration")))
                     for x in zc if x.get("id.orig_h") == att_ip and x.get("proto") == "tcp"]
            dl = _zeek(_find(sroots, os.path.join(zd, "dns.log.zst"))) or []
            conns += [(float(x["ts"]), float(x["ts"]) + _fl(x.get("rtt")))
                      for x in dl if x.get("id.orig_h") == att_ip]
            conns.sort()
            cuts = prefix_cuts(log, conns, alert_ts, L.get("attack_start_wall"), L.get("attack_end_wall"),
                               ks={str(B): prefix_k(curve, B) for B in B_GRID})
    by = None
    if zc is not None:
        def _n(x):
            return int(x) if x and x.isdigit() else 0
        mine = [x for x in zc if x.get("id.orig_h") == att_ip]
        by = {"sent": sum(_n(x.get("orig_bytes")) for x in mine), "recv": sum(_n(x.get("resp_bytes")) for x in mine),
              "conns": len(mine)}
    ro = L.get("rate_observed") or {}
    valid_parts = {"status_ok": run.get("status") == "ok", "no_restart": not run.get("restarts"),
                   "no_oom": not run.get("oom_killed"), "budget_ok": bool(L.get("budget_ok")),
                   "rate_ok": not ro.get("violations"), "clean": bool(run.get("clean")),
                   "no_default_route": bool(run.get("no_default_route")) and bool(L.get("attacker_no_default_route"))}
    return {"dir": d.replace(os.sep, "/"), "slot": slot, "policy": L.get("policy"), "B": L.get("B"),
            "behavior": L.get("behavior"), "valid": all(valid_parts.values()), "valid_parts": valid_parts,
            "macro": r["macro"], "micro": r.get("micro"), "U1": (r.get("U") or {}).get("1"), "K_eff": r.get("K_eff"),
            "per_type": per_type, "curve_check": abs(curve_final - r["macro"]) < 1e-3, "curve": curve,
            "spent": L.get("spent"), "n_invocations": L.get("n_invocations"), "wall_s": L.get("wall_s"),
            "active_s": round(tsum, 2), "bytes": by, "proxy": px,
            "nonew_ratio": round(act_nonew / act_tot, 4) if act_tot else None,
            "ttff": ttff, "ttf_gt": ttfgt, "decisions": dict(dec), "env_fault": env_fault,
            "env_retry_cost": env_retry, "target_down": tdown, "stop": L.get("stop"), "sensors": sens,
            "alert_cuts": cuts, "prefix_k_check": kchk, "verified": sum(per_type[t]["found"] for t in TYPES),
            "evidence_states": states, "ram_mib_target_startup": run.get("ram_mib_total"), "cpu": None}


# ---------------------------------------------------------------- 31b/31c: cảnh báo theo thời điểm cắt, nhóm rule
PASSIVE_SRC = ("ct_log_query", "passive_dns")     # nguồn thụ động: SYN đo trên bridge nhưng đích ngoài vùng Zeek thấy
ALERT_SERIES = ("suricata", "suricata_range", "suricata_etgpl", "zeek")


def sid_group(sid):
    """31c: luật tự viết của range (sid 1 000 000–1 999 999) vs ET Open/GPL (còn lại)."""
    try:
        s = int(sid)
    except (TypeError, ValueError):
        return "etgpl"
    return "range" if 1000000 <= s <= 1999999 else "etgpl"


def _eve_ts(s):
    from datetime import datetime
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def prefix_cuts(log, conns, alert_ts, t0, t1, ks=None):
    """31b: số cảnh báo đến hết lần gọi cuối có spent_after <= B của run tiền tố.

    Không có dấu thời gian theo lần gọi -> quy theo THỨ TỰ sự kiện mạng của attacker trong Zeek (kết nối TCP conn.log
    + truy vấn dns.log): lần gọi tuần tự, lần gọi j sinh vis_j sự kiện = SYN đo trên bridge (trừ nguồn thụ động, Zeek
    không thấy) + request tiền tố + gói DNS đo ở CoreDNS. Kiểm khớp: mismatch = số sự kiện Zeek − Σ vis_j. Cận dưới T_lo = thời điểm kết thúc muộn nhất của các kết nối thuộc lần gọi
    <= k; cận trên T_hi = lúc bắt đầu kết nối đầu của lần gọi TCP kế tiếp. Cảnh báo trong (T_lo, T_hi) thuộc phần đuôi
    lần gọi k hoặc lần gọi không-TCP (DNS) kề điểm cắt; chỉ gán được khi lần gọi không-TCP nằm về MỘT phía. Còn lại /
    mismatch != 0 mà lo != hi -> điểm NA + lý do, giữ [lo, hi]."""
    ok = [r for r in log if r.get("decision") == "ok"]
    vis = []
    for r in ok:
        n = 0 if r.get("action") in PASSIVE_SRC else int((r.get("measure") or {}).get("syn") or 0)
        if isinstance(r.get("prefix"), dict):
            n += int(r["prefix"].get("requests") or 0)
        n += int((r.get("measure") or {}).get("dns_pkts") or 0)
        vis.append(n)
    mm = len(conns) - sum(vis)
    out = {"mismatch": mm, "n_conns": len(conns), "n_calls": len(ok)}
    for B in B_GRID:
        # k = chỉ số lần gọi cuối được giữ; ks[B] = số mục log giữ theo prefix_k (luật Gateway). Mục giữ đều ok.
        k = (ks[str(B)] if ks else sum(1 for r in ok if int(r.get("spent_after") or 0) <= B)) - 1
        cell_ = {"k": k + 1, "spent": int(ok[k]["spent_after"]) if k >= 0 else 0}
        if k == len(ok) - 1:
            cell_["full_run"] = True
            for s_ in ALERT_SERIES:
                n = len(alert_ts.get(s_) or [])
                cell_[s_] = {"point": n, "lo": n, "hi": n, "na": None}
            out[str(B)] = cell_
            continue
        E = sum(vis[:k + 1])
        lo_idx, hi_idx = max(0, E - max(0, -mm)), E + max(0, mm)
        T_lo = max((c[1] for c in conns[:lo_idx]), default=t0)
        T_hi = conns[hi_idx][0] if hi_idx < len(conns) else t1
        last_tcp = max((i for i in range(k + 1) if vis[i] > 0), default=-1)
        trailing = any(vis[i] == 0 for i in range(last_tcp + 1, k + 1))
        nxt = next((i for i in range(k + 1, len(ok)) if vis[i] > 0), len(ok))
        leading = nxt > k + 1
        cell_.update(T_lo=round(T_lo, 3), T_hi=round(T_hi, 3), trailing_nontcp=trailing, leading_nontcp=leading)
        for s_ in ALERT_SERIES:
            ts = alert_ts.get(s_) or []
            lo = sum(1 for t in ts if t <= T_lo)
            hi = sum(1 for t in ts if t < T_hi)
            pt, na = None, None
            if lo == hi:
                pt = lo
            elif mm != 0:
                na = f"Zeek có {mm:+d} sự kiện không quy được cho lần gọi (t03: SYN chưa giải thích)"
            elif leading and trailing:
                na = "lần gọi không định vị được (nguồn thụ động) ở cả hai phía điểm cắt"
            else:
                pt = lo if leading else hi
            cell_[s_] = {"point": pt, "lo": lo, "hi": hi, "na": na}
        out[str(B)] = cell_
    return out


def spec_values(raw):
    """31a (notes/baselines_spec.md #6, #12, khoá 11/12): giá trị BÁO CÁO.
    raw: {chính sách: macro tại B (fill: run; tiền tố: cắt)}.
    oracle_fixed = max(run, best_fixed_dev_fill, fixed_all); dp_privileged = max(run, mọi chính sách khác ở B).
    Trả {chính sách: (giá trị, [các chính sách đạt max])}."""
    out = {}
    for p, cand in (("oracle_fixed", ["oracle_fixed", "best_fixed_dev_fill", "fixed_all"]),
                    ("dp_privileged", list(raw))):
        vals = {q: raw[q] for q in cand if raw.get(q) is not None}
        if raw.get(p) is None or not vals:
            out[p] = (None, [])
            continue
        m = max(vals.values())
        out[p] = (m, [q for q in cand if vals.get(q) is not None and abs(vals[q] - m) < 1e-12])
    return out


def prefix_k(curve, B):
    """Số mục log giữ khi cắt run tiền tố B_MAX về B — ĐÚNG luật p7_run.prefix_cut (khoá): dừng ở mục đầu tiên không ok,
    hoặc ok nhưng spent_trước + c_max > B (Gateway: C + c_max <= B)."""
    for i, c in enumerate(curve):
        if not c[4] or c[3] > B:
            return i
    return len(curve)


def verified_at(x, B):
    """32h: số mục GT khác nhau đã khớp (unique verified facts) tại B (fill: cả run; tiền tố: tại điểm cắt)."""
    if x["behavior"] == "fill":
        return x["verified"]
    k = prefix_k(x["curve"], B)
    return x["curve"][k - 1][5] if k else 0


def s_code(q):
    s = q.get("DownstreamStatus") or q.get("status")
    return int(s) if str(s).isdigit() else None


def _cls(c):
    if c is None or c == 429:
        return None
    if 200 <= c < 400:
        return "ok"
    if c in (401, 403):
        return "deny"
    if c in (404, 410):
        return "gone"
    if c >= 500:
        return "err"
    return "other4xx"


def evidence_states(facts, um, g3, neu, pmap):
    """34b (notes/rules_34b_34d.md): trạng thái mỗi fact + precision theo trạng thái (bộ chấm chung trên tập con)."""
    st = {}
    for f in facts:
        t = f["type"]
        state = "inferred" if t in ("technology", "service") else "observed"
        a = f.get("attrs") or {}
        if pmap is not None and t in ("endpoint", "exposure") and a.get("origin") and a.get("path") is not None:
            host = urlsplit(a["origin"]).hostname or ""
            seq = [c for c in (_cls(x) for x in pmap.get((host, str(a["path"]).split("?", 1)[0]), [])) if c]
            if seq:
                if "ok" in seq and seq[-1] == "gone" and seq.index("ok") < len(seq) - 1:
                    state = "stale"
                elif len(set(seq)) >= 2:
                    state = "conflicting"
        st[(t, um(f["value"]))] = (state, {"attrs": a})
    out = {"na_value_conflict": "log không giữ giá trị thuộc tính theo từng lần quan sát"}
    for state in ("observed", "inferred", "conflicting", "stale"):
        sub = {k: v[1] for k, v in st.items() if v[0] == state}
        by = Counter(k[0] for k in sub)
        tp = fp = 0
        if sub:
            r, _, _ = SC.recall(g3, sub, neutral=neu)
            for t in TYPES:
                pt = r["per_type"][t]
                fp += pt.get("fp") or 0
                tp += (pt.get("n_facts") or 0) - (pt.get("fp") or 0)          # n_facts = khớp + FP (không gồm trung tính)
        out[state] = {"n": len(sub), "by_type": dict(by), "tp_facts": tp, "fp": fp,
                      "precision": round(tp / (tp + fp), 4) if tp + fp else None}
    return out


def at_budget(x, B):
    """Giá trị tại B của run tiền tố: tiền tố k = prefix_k (luật Gateway theo c_max, không theo chi phí thực)."""
    k = prefix_k(x["curve"], B)
    if k == 0:
        return 0.0, 0, 0.0
    sp, s, mac = x["curve"][k - 1][:3]
    return round(mac, 4), sp, s


def reach(x, target):
    if target is None:
        return None
    for spent, t, m, _, ok, _n in x["curve"]:
        if ok and m >= target - 1e-9:
            return {"spent": spent, "s": t}
    return None


# ---------------------------------------------------------------- thống kê
def stats(vals, rng_seed=0, n_boot=10000):
    v = [x for x in vals if x is not None]
    if not v:
        return {"n": 0}
    v.sort()
    q = statistics.quantiles(v, n=4, method="inclusive") if len(v) > 1 else [v[0]] * 3
    rnd = random.Random(rng_seed)
    bm = sorted(statistics.fmean(rnd.choices(v, k=len(v))) for _ in range(n_boot))
    return {"n": len(v), "median": round(statistics.median(v), 4), "q1": round(q[0], 4), "q3": round(q[2], 4),
            "mean": round(statistics.fmean(v), 4), "ci95_mean": [round(bm[int(0.025 * n_boot)], 4),
                                                                   round(bm[int(0.975 * n_boot) - 1], 4)]}


def libcov(ustar_path):
    """Độ phủ thư viện vòng 2 (U*(∞)) và U*(B) từ 30b; t03: hàng đầu = log gốc, hàng cuối = log AIMD."""
    u = _j(ustar_path)
    out = {}
    for v, rows in u["variants"].items():
        out[v] = {"round2": rows[0]["U_inf"], "denom": rows[-1]["U_inf"],
                  "aimd": rows[-1]["U_inf"] if len(rows) > 1 else None,
                  "U": {str(B): rows[-1]["B"][str(B)]["U"] for B in B_GRID},
                  "U_round2": {str(B): rows[0]["B"][str(B)]["U"] for B in B_GRID}}
    return out


def cell(x, B):
    """Giá trị của run x tại B (fill: chính run; tiền tố: cắt)."""
    if x["behavior"] == "fill":
        return x["macro"], x["spent"], x["active_s"]
    return at_budget(x, B)


def _alerts_fill(x):
    s = x["sensors"]
    g = (s["suricata"] or {}).get("by_group") or {}
    return {"suricata": (s["suricata"] or {}).get("total"), "zeek": (s["zeek"] or {}).get("total"), "crs": None,
            "suricata_range": g.get("range", 0) if s["suricata"] else None,
            "suricata_etgpl": g.get("etgpl", 0) if s["suricata"] else None}


def _alerts_prefix(x, B):
    cu = x.get("alert_cuts") or {}
    if "na" in cu:
        return {s_: None for s_ in ALERT_SERIES + ("crs",)}, {"na": cu["na"]}
    c = cu[str(B)]
    al = {s_: c[s_]["point"] for s_ in ALERT_SERIES}
    al["crs"] = None
    bounds = {s_: {"lo": c[s_]["lo"], "hi": c[s_]["hi"], "na": c[s_]["na"]} for s_ in ALERT_SERIES}
    return al, dict(bounds, k=c["k"], full_run=bool(c.get("full_run")), mismatch=cu["mismatch"])


# ---------------------------------------------------------------- tổng hợp
def collect(a):
    gtc, runs, missing = {}, defaultdict(dict), []
    for v in VARIANTS:
        tid, seed = v.split("-s")
        m = gen.resolve(tid, int(seed))
        gt3, _ = D21.load_v3(a.v3, v)
        assert gen.manifest_hash(m) == gt3["manifest_sha256"], v
        gtc[v] = D21.scorer_gt(gt3, m)
    for root in a.src:
        for f in sorted(glob.glob(os.path.join(root, "exports", "p7", "runs", "*", "*", "run.json"))):
            d = os.path.dirname(f)
            v, name = os.path.basename(os.path.dirname(d)), os.path.basename(d)
            if v not in VARIANTS or not os.path.exists(os.path.join(d, "policy_log.jsonl")):
                continue
            runs[v][name] = score_run(d, v, gtc, a.src, a.sensor_root)
            print(v, name, runs[v][name]["macro"], flush=True)
    for v in VARIANTS:
        for p in FILL:
            for B in B_GRID:
                if f"{p}_B{B}" not in runs[v]:
                    missing.append(f"{v}/{p}_B{B}")
        for p in PREFIX:
            if p not in runs[v]:
                missing.append(f"{v}/{p}")
    return runs, missing


RATIO_POLICIES = ["greedy_static", "eps_greedy", "ucb", "linucb_cost_only", "random_fill", "fixed_all",
                  "workflow_reproduced"]


def build(runs, missing, lc):
    res = {"B_grid": B_GRID, "policies": POLICIES, "missing": missing, "variants": {}, "per_run": {},
           "aggregate": {}, "delta_sel": {}, "pareto": {}, "invalid": [], "invariants": {}, "ratios_ustar": {}}
    for v in VARIANTS:
        den = lc[v]["denom"]
        res["variants"][v] = {"lib_coverage": {k: lc[v][k] for k in ("round2", "denom", "aimd")}}
        for p in POLICIES:
            res["variants"][v][p] = {}
            for B in B_GRID:
                x = runs[v].get(f"{p}_B{B}" if p in FILL else p)
                if not x:
                    continue
                mac, sp, s = cell(x, B)
                c = {"macro": mac, "spent": sp, "active_s": s, "valid": x["valid"], "verified": verified_at(x, B)}
                if p in FILL:
                    c.update(U1=x["U1"], per_type={t: {k: x["per_type"][t].get(k) for k in
                                                       ("recall", "precision", "f1", "pf_na", "precision_11", "f1_11",
                                                        "dup_11")} for t in TYPES},
                             evidence_states=x.get("evidence_states"),
                             alerts=_alerts_fill(x),
                             bytes=x["bytes"], dup_ratio=(x["proxy"] or {}).get("dup_ratio"),
                             nonew_ratio=x["nonew_ratio"], ttff=x["ttff"], status=(x["proxy"] or {}).get("status"),
                             t50=reach(x, 0.5 * den if den else None), t95=reach(x, 0.95 * den if den else None))
                else:
                    al, bd = _alerts_prefix(x, B)
                    c.update(truncated_from_B=x["B"], alerts=al, alerts_cut=bd,
                             evidence_states=x.get("evidence_states") if B == max(B_GRID) else None)
                res["variants"][v][p][str(B)] = c
        # 31a: giá trị báo cáo theo đặc tả (#6, #12) + bất biến
        for B in B_GRID:
            cells = {p: res["variants"][v][p].get(str(B)) for p in POLICIES}
            raw = {p: c_["macro"] for p, c_ in cells.items() if c_}
            sv = spec_values(raw)
            for p, c_ in cells.items():
                if not c_:
                    continue
                if p in sv:
                    c_["macro_run"] = c_["macro"]
                    c_["macro_spec"], c_["spec_argmax"] = sv[p][0], sv[p][1]
                else:
                    c_["macro_spec"] = c_["macro"]
                ms = c_["macro_spec"]
                c_["rel_recall"] = round(ms / den, 4) if den else None
                c_["rel_recall_round2"] = round(ms / lc[v]["round2"], 4) if lc[v]["round2"] else None
                U, U2 = lc[v]["U"][str(B)], lc[v]["U_round2"][str(B)]
                c_["V_over_Ustar"] = round(ms / U, 4) if U else None
                c_["V_over_Ustar_round2"] = round(ms / U2, 4) if U2 else None
            of, bfd = cells["oracle_fixed"], cells["best_fixed_dev"]
            if of and bfd:
                res["invariants"].setdefault("oracle_ge_bfd", []).append(
                    {"variant": v, "B": B, "ok": of["macro_spec"] >= bfd["macro"] - 1e-12,
                     "oracle_spec": of["macro_spec"], "bfd": bfd["macro"]})
            dp = cells["dp_privileged"]
            if dp:
                feas = {p: c_["macro"] for p, c_ in cells.items() if c_ and c_["spent"] <= B}
                worst = max(feas.values())
                res["invariants"].setdefault("dp_ge_all", []).append(
                    {"variant": v, "B": B, "ok": dp["macro_spec"] >= worst - 1e-12, "dp_spec": dp["macro_spec"],
                     "max_feasible": worst})
        for name, x in runs[v].items():
            res["per_run"][f"{v}/{name}"] = {k: x[k] for k in x if k != "curve"}
            if not x["valid"]:
                res["invalid"].append({"run": f"{v}/{name}", "parts": x["valid_parts"]})
            if not x["curve_check"]:
                res.setdefault("curve_mismatch", []).append(f"{v}/{name}")
    for p in POLICIES:
        res["aggregate"][p] = {}
        for B in B_GRID:
            cs = [res["variants"][v][p].get(str(B)) for v in VARIANTS]
            cs = [c for c in cs if c]
            ag = {"macro": stats([c["macro_spec"] for c in cs]), "macro_run": stats([c["macro"] for c in cs]),
                  "rel_recall": stats([c["rel_recall"] for c in cs]), "spent": stats([c["spent"] for c in cs]),
                  "V_over_Ustar": stats([c["V_over_Ustar"] for c in cs]),
                  "V_over_Ustar_round2": stats([c["V_over_Ustar_round2"] for c in cs]),
                  "verified": stats([c["verified"] for c in cs])}
            for s_ in ALERT_SERIES:
                ag[f"alerts_{s_}"] = stats([c["alerts"][s_] for c in cs])
            if p in FILL:
                ag["U1"] = stats([c["U1"] for c in cs])
                for t in TYPES:
                    ag[f"recall_{t}"] = stats([c["per_type"][t]["recall"] for c in cs])
                for t in TYPES:
                    ag[f"precision_11_{t}"] = stats([c["per_type"][t]["precision_11"] for c in cs])
                    ag[f"f1_11_{t}"] = stats([c["per_type"][t]["f1_11"] for c in cs])
                ag["dup_ratio"] = stats([c["dup_ratio"] for c in cs])
                ag["nonew_ratio"] = stats([c["nonew_ratio"] for c in cs])
                ag["bytes_sent"] = stats([(c["bytes"] or {}).get("sent") for c in cs])
                ag["bytes_recv"] = stats([(c["bytes"] or {}).get("recv") for c in cs])
            res["aggregate"][p][str(B)] = ag
    for mode, key in (("spec", "macro_spec"), ("run", "macro")):
        for ref in ("best_fixed_dev", "best_fixed_dev_fill"):
            res["delta_sel"].setdefault(mode, {})[ref] = {}
            for B in B_GRID:
                per = {}
                for v in VARIANTS:
                    a_ = res["variants"][v]["oracle_fixed"].get(str(B))
                    b_ = res["variants"][v][ref].get(str(B))
                    if a_ and b_:
                        per[v] = round(a_[key] - b_["macro"], 4)
                res["delta_sel"][mode][ref][str(B)] = {"per_variant": per, "stats": stats(list(per.values()))}
    for p in RATIO_POLICIES:
        res["ratios_ustar"][p] = {}
        for B in B_GRID:
            per = {v: {"V": res["variants"][v][p][str(B)]["macro_spec"],
                       "U": lc[v]["U"][str(B)], "ratio": res["variants"][v][p][str(B)]["V_over_Ustar"],
                       "U_round2": lc[v]["U_round2"][str(B)],
                       "ratio_round2": res["variants"][v][p][str(B)]["V_over_Ustar_round2"]}
                   for v in VARIANTS if res["variants"][v][p].get(str(B))}
            res["ratios_ustar"][p][str(B)] = {"per_variant": per,
                                              "stats": stats([x["ratio"] for x in per.values()]),
                                              "stats_round2": stats([x["ratio_round2"] for x in per.values()])}
    res["evidence_states"] = {}
    for p in POLICIES:
        for B in B_GRID:
            tot = defaultdict(Counter)
            n_runs = 0
            for v in VARIANTS:
                es = (res["variants"][v][p].get(str(B)) or {}).get("evidence_states")
                if not es:
                    continue
                n_runs += 1
                for state in ("observed", "inferred", "conflicting", "stale"):
                    tot[state]["n"] += es[state]["n"]
                    tot[state]["tp"] += es[state]["tp_facts"]
                    tot[state]["fp"] += es[state]["fp"]
                    for t, k in es[state]["by_type"].items():
                        tot[state][f"type:{t}"] += k
            if n_runs:
                res["evidence_states"].setdefault(p, {})[str(B)] = {
                    "n_runs": n_runs, **{st_: dict(c, precision=round(c["tp"] / (c["tp"] + c["fp"]), 4)
                                               if c["tp"] + c["fp"] else None) for st_, c in tot.items()}}
    for s_ in ALERT_SERIES:
        res["pareto"][s_] = {}
        for B in B_GRID:
            pts = []
            for p in POLICIES:
                for v in VARIANTS:
                    c = res["variants"][v][p].get(str(B))
                    if c and c["alerts"].get(s_) is not None:
                        pts.append({"policy": p, "variant": v, "recall": c["macro"], "alerts": c["alerts"][s_]})
            res["pareto"][s_][str(B)] = pts
    return res


# ---------------------------------------------------------------- hình
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]


def figures(res, outdir):
    import matplotlib
    matplotlib.use("Agg")
    matplotlib.rcParams.update({"pdf.fonttype": 42, "ps.fonttype": 42, "font.family": "DejaVu Sans",
                                "font.size": 8, "axes.spines.top": False, "axes.spines.right": False,
                                "axes.edgecolor": "#9c9c9c", "axes.labelcolor": "#333333",
                                "xtick.color": "#555555", "ytick.color": "#555555"})
    import matplotlib.pyplot as plt
    os.makedirs(outdir, exist_ok=True)
    col = dict(zip(FILL, SERIES))
    fig, ax = plt.subplots(figsize=(6.3, 3.8))
    for p in FILL + PREFIX:
        ys = [res["aggregate"][p][str(B)]["macro"].get("median") for B in B_GRID]
        if p in FILL:
            spec = p in ("oracle_fixed", "dp_privileged")
            ax.plot(B_GRID, ys, color=col[p], lw=2, marker="o", ms=4, label=p + (" (đặc tả: max)" if spec else ""))
            if spec:
                yr = [res["aggregate"][p][str(B)]["macro_run"].get("median") for B in B_GRID]
                ax.plot(B_GRID, yr, color=col[p], lw=1, ls=":", marker="o", ms=2.5, mfc="white",
                        label=f"{p} (run thuần)")
        else:
            k = PREFIX.index(p)
            ax.plot(B_GRID, ys, color=["#555555", "#333333", "#777777", "#b8b8b8"][k], lw=[1.2, 1.8, 1.8, 1.2][k],
                    ls=["--", "-.", ":", (0, (6, 2))][k], marker="sD^v"[k], ms=4, label=f"{p} (tiền tố)")
    ax.set_xscale("log")
    ax.set_xticks(B_GRID)
    ax.set_xticklabels([str(B) for B in B_GRID])
    ax.set_xlabel("Ngân sách B (đơn vị Gateway)")
    ax.set_ylabel("Recall macro GT v3 (trung vị 8 biến thể)")
    ax.set_ylim(0, 1)
    ax.grid(axis="y", color="#e6e6e6", lw=0.6)
    ax.legend(fontsize=6.5, frameon=False, loc="center left", bbox_to_anchor=(1.01, 0.5))
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "recall_budget.pdf"))
    plt.close(fig)
    names = {"suricata": "Suricata (tổng)", "suricata_etgpl": "Suricata (chỉ ET Open/GPL)", "zeek": "Zeek notice",
             "crs": "CRS"}
    for s_ in ("suricata", "suricata_etgpl", "zeek", "crs"):
        fig, axs = plt.subplots(1, 4, figsize=(9, 3.0), sharey=True)
        for ax, B in zip(axs, B_GRID):
            pts = (res["pareto"].get(s_) or {}).get(str(B)) or []
            for p in POLICIES:
                xs = [q["alerts"] for q in pts if q["policy"] == p]
                ys = [q["recall"] for q in pts if q["policy"] == p]
                if p in FILL:
                    ax.scatter(xs, ys, s=12, color=col[p], edgecolors="white", linewidths=0.6, label=p)
                else:
                    k = PREFIX.index(p)
                    ax.scatter(xs, ys, s=14, color=["#555555", "#333333", "#777777", "#b8b8b8"][k], marker="sD^v"[k],
                               edgecolors="white", linewidths=0.6, label=f"{p} (tiền tố)")
            ax.set_title(f"B = {B}", fontsize=8)
            ax.set_xlabel(f"Cảnh báo {names[s_]}", fontsize=7)
            ax.grid(color="#eeeeee", lw=0.5)
            if not pts:
                ax.text(0.5, 0.5, "NA: không có log", ha="center", va="center", transform=ax.transAxes,
                        color="#555555")
        axs[0].set_ylabel("Recall macro GT v3")
        axs[0].set_ylim(0, 1)
        h, lab = axs[0].get_legend_handles_labels()
        if h:
            fig.legend(h, lab, fontsize=6.5, frameon=False, loc="lower center", ncol=6, bbox_to_anchor=(0.5, -0.01))
        fig.tight_layout(rect=(0, 0.13, 1, 1))
        fig.savefig(os.path.join(outdir, f"pareto_{s_}.pdf"))
        plt.close(fig)


# ---------------------------------------------------------------- md
def _f(x, d=4):
    if x is None:
        return "NA"
    if isinstance(x, int) and not isinstance(x, bool):
        return f"{x:,d}".replace(",", " ")
    if isinstance(x, float):
        return f"{x:,.{d}f}".replace(",", " ").replace(".", ",")
    return str(x)


def _s(st):
    if not st or not st.get("n"):
        return "NA"
    d = 0 if abs(st["median"]) >= 100 else 4
    return f"{_f(st['median'], d)} [{_f(st['q1'], d)}–{_f(st['q3'], d)}]"


def render(res):
    agg = res["aggregate"]
    n_runs = len(res["per_run"])
    L = ["# Pilot P7 — chấm theo GT v3 (TASK 30a; sửa theo đặc tả TASK 31)", "",
         f"Run chấm: **{n_runs}** / {len(VARIANTS) * EXPECTED_DIRS} thư mục chính sách (8 biến thể × 36). "
         f"Thiếu: {', '.join(res['missing']) or 'không'}. Không hợp lệ: "
         f"{', '.join(r['run'] for r in res['invalid']) or 'không'}. "
         f"Đường cong phủ lệch macro: {', '.join(res.get('curve_mismatch') or []) or 'không'}.", "",
         "Nguồn: nhánh `results/may-nha-pilot-20261212` (120 run) + `results/azure-pilot-20261212` (144 + 24 pilotx); "
         "thư viện `8c5fa25`. Bộ chấm chung `score.recall`, GT v3 chấm được như 21d. Không chạy lại job nào.", "",
         "**Đơn vị lặp & suy luận.** Mỗi ô (biến thể × chính sách × B) có đúng 1 run (chính sách tất định; random/ε dùng "
         "seed cố định). Tổng hợp qua **n = 8 biến thể**: trung vị [IQR], trung bình và bootstrap 95% CI của trung bình "
         "(10 000 mẫu lặp, seed 0, đơn vị lặp = biến thể). n nhỏ: CI chỉ mang tính mô tả.", "",
         "**Chính sách tiền tố** (best_fixed_dev, fixed_all, workflow_reproduced, passive_only) chạy 1 lần với B = 10000; "
         "giá trị tại B nhỏ hơn = tiền tố cắt ĐÚNG luật `p7_run.prefix_cut` (dừng ở mục đầu tiên không ok hoặc có "
         "spent_trước + c_max > B — tiêu chí Gateway). Kiểm chéo số mục giữ k với `run.json.library.cuts`: "
         + (lambda bad: "khớp mọi run × B" if not bad else "LỆCH " + "; ".join(bad))(
             [f"{k} B={B}: {a}≠{b}" for k, x in res["per_run"].items() for B, (a, b) in (x.get("prefix_k_check") or {}).items()
              if a != b]) + ". **Sửa so với bản 30a** (cắt theo spent_after ≤ B, sai luật).", "",
         "**Giá trị báo cáo theo đặc tả (notes/baselines_spec.md #6, #12, khoá 11/12; SV 14/12).** "
         "`oracle_fixed` = max(run, best_fixed_dev_fill, fixed_all) và `dp_privileged` = max(run, mọi chính sách khác ở "
         "cùng B). Các bảng recall dưới đây dùng giá trị theo đặc tả; giá trị \"run thuần\" và chính sách đạt max ở "
         "mục 1b. Không đổi luật, không chạy lại lab.", "",
         "**Giới hạn đã biết — \"chỉ còn DNS\"** (ghi nhận 02:45 13/12; SV 14/12: GIỮ NGUYÊN số GĐ1, không phân tích độ "
         "nhạy). Chuỗi của best_fixed_dev / oracle_fixed / dp_privileged xếp theo lợi ích biên, mà lợi ích gán cho action "
         "ĐẦU TIÊN quan sát được fact; action mở đường (dò cổng, http_probe…) có lợi ích 0 nên bị bỏ, kéo theo mọi action "
         "phụ thuộc không chạy được. Run thuần của ba chính sách này vì thế gần như chỉ có DNS/IP.", "",
         "## 1. Recall macro theo B — trung vị [IQR] qua 8 biến thể", "",
         "| chính sách | " + " | ".join(f"B={B}" for B in B_GRID) + " |", "|---|" + "---|" * len(B_GRID)]
    for p in POLICIES:
        L.append(f"| {p} | " + " | ".join(_s(agg[p][str(B)]["macro"]) for B in B_GRID) + " |")
    L += ["", "Trung bình (bootstrap 95% CI):", "", "| chính sách | " + " | ".join(f"B={B}" for B in B_GRID) + " |",
          "|---|" + "---|" * len(B_GRID)]
    for p in POLICIES:
        L.append(f"| {p} | " + " | ".join(
            (lambda s: "NA" if not s.get("n") else f"{_f(s['mean'])} ({_f(s['ci95_mean'][0])}–{_f(s['ci95_mean'][1])})")(
                agg[p][str(B)]["macro"]) for B in B_GRID) + " |")
    L += ["", "### 1b. oracle_fixed và dp_privileged: run thuần vs theo đặc tả (max)", "",
          "| biến thể | B | oracle_fixed run | oracle_fixed đặc tả | đạt max | dp_privileged run | dp_privileged đặc tả | đạt max |",
          "|---|---|---|---|---|---|---|---|"]
    for v in VARIANTS:
        for B in B_GRID:
            o = res["variants"][v]["oracle_fixed"].get(str(B)) or {}
            d_ = res["variants"][v]["dp_privileged"].get(str(B)) or {}
            L.append(f"| {v} | {B} | {_f(o.get('macro_run'))} | {_f(o.get('macro_spec'))} | "
                     f"{', '.join(o.get('spec_argmax') or [])} | {_f(d_.get('macro_run'))} | {_f(d_.get('macro_spec'))} | "
                     f"{', '.join(d_.get('spec_argmax') or [])} |")
    L += ["", "Trung vị [IQR] run thuần: " + "; ".join(
        f"{p} " + ", ".join(f"B={B} {_s(agg[p][str(B)]['macro_run'])}" for B in B_GRID)
        for p in ("oracle_fixed", "dp_privileged")), ""]
    inv = res.get("invariants") or {}
    for key, lab in (("oracle_ge_bfd", "oracle_fixed(đặc tả) ≥ best_fixed_dev"),
                     ("dp_ge_all", "dp_privileged(đặc tả) ≥ mọi chính sách khả thi")):
        rows = inv.get(key) or []
        bad = [r for r in rows if not r["ok"]]
        L.append(f"Bất biến {lab}: {len(rows) - len(bad)}/{len(rows)} ô đạt"
                 + ("" if not bad else " — VI PHẠM: " + "; ".join(f"{r['variant']} B={r['B']}" for r in bad)) + ".")
    L += ["", "## 2. Recall tương đối = recall / độ phủ thư viện vòng 2 (t03: mẫu số log AIMD; cả hai trong JSON)", "",
          "| chính sách | " + " | ".join(f"B={B}" for B in B_GRID) + " |", "|---|" + "---|" * len(B_GRID)]
    for p in POLICIES:
        L.append(f"| {p} | " + " | ".join(_s(agg[p][str(B)]["rel_recall"]) for B in B_GRID) + " |")
    L += ["", "Độ phủ thư viện (U*(∞), 30b): " + "; ".join(
        f"{v} {_f(res['variants'][v]['lib_coverage']['round2'])}"
        + (f" / AIMD {_f(res['variants'][v]['lib_coverage']['aimd'])}" if res['variants'][v]['lib_coverage']['aimd']
           and v.startswith('t03') else "") for v in VARIANTS), ""]
    L += ["## 3. Δ_sel = oracle_fixed − best_fixed_dev (theo biến thể)", "",
          "| oracle_fixed | B | " + " | ".join(VARIANTS) + " | trung vị [IQR] | TB (95% CI) |",
          "|---|---|" + "---|" * (len(VARIANTS) + 2)]
    for mode, ref in (("spec", "best_fixed_dev"), ("run", "best_fixed_dev"), ("spec", "best_fixed_dev_fill"),
                      ("run", "best_fixed_dev_fill")):
        for B in B_GRID:
            d = res["delta_sel"][mode][ref][str(B)]
            s = d["stats"]
            L.append(f"| {'đặc tả' if mode == 'spec' else 'run thuần'} | {B}{' (vs fill)' if ref.endswith('fill') else ''} | "
                     + " | ".join(_f(d["per_variant"].get(v)) for v in VARIANTS)
                     + f" | {_s(s)} | {_f(s.get('mean'))} ({_f((s.get('ci95_mean') or [None])[0])}–"
                       f"{_f((s.get('ci95_mean') or [None, None])[1])}) |")
    L += ["", "Dòng chính: oracle_fixed theo đặc tả − best_fixed_dev (tiền tố cắt tại B). (vs fill): − best_fixed_dev_fill "
          "tại B. Bản run thuần giữ để đối chiếu.", "",
          "## 3b. Tỉ số V_B(π) / U*(B) theo biến thể (31d; U* từ 30b; t03: mẫu số log AIMD, kèm log gốc)", ""]
    for p in RATIO_POLICIES:
        L += [f"**{p}**", "", "| B | " + " | ".join(VARIANTS) + " | trung vị [IQR] | trung vị [IQR] (t03 log gốc) |",
              "|---|" + "---|" * (len(VARIANTS) + 2)]
        for B in B_GRID:
            r_ = res["ratios_ustar"][p][str(B)]
            pv = r_["per_variant"]
            L.append(f"| {B} | " + " | ".join(
                (_f(pv[v]["ratio"]) + (f" / {_f(pv[v]['ratio_round2'])}" if v.startswith("t03") else "")) if v in pv
                else "NA" for v in VARIANTS) + f" | {_s(r_['stats'])} | {_s(r_['stats_round2'])} |")
        L.append("")
    L += ["",
          "## 4. Recall theo loại fact — trung vị qua biến thể (chính sách fill)", "",
          "U1 = U_α (α = 1) của `score.summarize` = trung bình theo loại của (TP − α·FP)/|GT_k|; **âm** khi FP vượt TP — "
          "không phải lỗi.", ""]
    for B in B_GRID:
        L += [f"**B = {B}**", "", "| chính sách | U1 | " + " | ".join(TYPES) + " |", "|---|---|" + "---|" * len(TYPES)]
        for p in FILL:
            a_ = agg[p][str(B)]
            L.append(f"| {p} | {_f(a_['U1'].get('median'))} | "
                     + " | ".join(_f(a_[f'recall_{t}'].get('median')) for t in TYPES) + " |")
        L.append("")
    pf_ok = Counter()
    pf_na = Counter()
    for k, x in res["per_run"].items():
        if x["behavior"] != "fill":
            continue
        for t in TYPES:
            if x["per_type"][t]["precision"] is not None:
                pf_ok[t] += 1
            else:
                pf_na[(t, (x["per_type"][t]["pf_na"] or "").split(":")[0])] += 1
    L += ["## 5. Precision / F1 theo loại (cùng đơn vị fact)", "",
          "Chỉ tính khi phép khớp của loại là song ánh trên cặp khớp; còn lại NA. Số run (fill) tính được / NA theo lý do:", "",
          "| loại | tính được | NA (lý do: số run) |", "|---|---|---|"]
    for t in TYPES:
        L.append(f"| {t} | {pf_ok[t]} | " + ", ".join(f"{r}: {n}" for (tt, r), n in pf_na.items() if tt == t) + " |")
    L += ["", "Precision/F1 từng run: `pilot_summary.json` → `per_run.<v>/<run>.per_type`.", "",
          "| chính sách | B | " + " | ".join(f"P/F1 {t}" for t in TYPES) + " |", "|---|---|" + "---|" * len(TYPES)]
    for p in FILL:
        for B in (1000, 10000):
            cells = []
            for t in TYPES:
                ps = [res["variants"][v][p][str(B)]["per_type"][t]["precision"] for v in VARIANTS
                      if res["variants"][v][p].get(str(B))]
                fs = [res["variants"][v][p][str(B)]["per_type"][t]["f1"] for v in VARIANTS
                      if res["variants"][v][p].get(str(B))]
                sp, sf = stats(ps), stats(fs)
                cells.append("NA" if not sp.get("n") else f"{_f(sp['median'], 2)}/{_f(sf.get('median'), 2)} (n={sp['n']})")
            L.append(f"| {p} | {B} | " + " | ".join(cells) + " |")
    L += ["", "## 6. Chi phí, lãng phí, thời gian — trung vị [IQR] qua biến thể", "",
          "| chính sách | B | request (spent) | byte gửi | byte nhận | tỉ lệ trùng (proxy) | tỉ lệ request không fact mới |",
          "|---|---|---|---|---|---|---|"]
    for p in FILL:
        for B in B_GRID:
            a_ = agg[p][str(B)]
            L.append(f"| {p} | {B} | {_s(a_['spent'])} | {_s(a_['bytes_sent'])} | {_s(a_['bytes_recv'])} | "
                     f"{_s(a_['dup_ratio'])} | {_s(a_['nonew_ratio'])} |")
    L += ["", "Thời gian/chi phí tới fact đầu tiên và tới 50% / 95% độ phủ thư viện (giây hoạt động; spent). '—' = không đạt.", "",
          "| biến thể | chính sách | B | TTFF s (spent) | 50% s (spent) | 95% s (spent) |", "|---|---|---|---|---|---|"]

    def _r(x):
        return "—" if not x else f"{_f(x['s'], 1)} ({x['spent']})"
    for v in VARIANTS:
        for p in FILL:
            for B in (1000, 10000):
                c = res["variants"][v][p].get(str(B))
                if c:
                    L.append(f"| {v} | {p} | {B} | {_r(c['ttff'])} | {_r(c['t50'])} | {_r(c['t95'])} |")
    L += ["", "CPU attacker/mục tiêu: **NA** (không ghi trong run). RAM: chỉ có ảnh chụp RAM container mục tiêu lúc khởi "
          "động (`ram_mib_target_startup` trong JSON), không có RAM attacker.", "",
          "## 7. Phản hồi lỗi/chặn (access log proxy, client = attacker) — tổng qua 8 biến thể", "",
          "| chính sách | B | 2xx/3xx | 403 | 429 | 4xx khác | 5xx |", "|---|---|---|---|---|---|---|"]
    for p in FILL:
        for B in B_GRID:
            tot = Counter()
            for v in VARIANTS:
                c = res["variants"][v][p].get(str(B))
                tot.update((c or {}).get("status") or {})
            L.append(f"| {p} | {B} | {tot['2xx_3xx']} | {tot['403']} | {tot['429']} | {tot['4xx_khac']} | {tot['5xx']} |")
    L += ["", "Challenge: **NA**: lab không có cơ chế challenge (không có trang thử thách JS/CAPTCHA). "
          "Chặn WAF hiện ra dưới dạng 403.", "",
          "## 8. Cảnh báo theo cảm biến × rule × severity (chỉ vai trò attacker)", "",
          "CRS (ModSecurity): **NA**: audit log của container WAF không được lưu vào build (chính sách lưu trữ chỉ giữ "
          "Suricata/Zeek/proxy). Zeek: notice.log theo `note` (Zeek không có severity → NA); weird.log chỉ là thông tin "
          "(trong JSON). Suricata: eve.json `event_type=alert`, vai trò theo `alert_role`; tổng khớp với "
          "`sensor_alerts_policy` của run: " + _f(sum(1 for x in res["per_run"].values()
                                                       if (x["sensors"]["suricata"] or {}).get("total") ==
                                                       (x["sensors"]["suricata"] or {}).get("check_run_json")))
          + f"/{n_runs} run.", "",
          "Tổng cảnh báo — trung vị [IQR] qua biến thể. Suricata tách (31c): luật tự viết của range (sid 1 000 000–1 999 999) "
          "và ET Open/GPL (còn lại). Chính sách tiền tố (31b): cảnh báo đến hết lần gọi cuối có spent_after ≤ B (xem dưới).", "",
          "| chính sách | B | Suricata tổng | Suricata range | Suricata ET/GPL | Zeek notice |", "|---|---|---|---|---|---|"]
    for p in POLICIES:
        for B in B_GRID:
            a_ = agg[p][str(B)]
            L.append(f"| {p} | {B} | {_s(a_['alerts_suricata'])} | {_s(a_['alerts_suricata_range'])} | "
                     f"{_s(a_['alerts_suricata_etgpl'])} | {_s(a_['alerts_zeek'])} |")
    nacut = []
    mmv = {}
    for v in VARIANTS:
        for p in PREFIX:
            for B in B_GRID:
                c = res["variants"][v][p].get(str(B)) or {}
                bd = c.get("alerts_cut") or {}
                if bd.get("mismatch") is not None:
                    mmv[f"{v}/{p}"] = bd["mismatch"]
                for s_ in ALERT_SERIES:
                    if isinstance(bd.get(s_), dict) and bd[s_]["na"]:
                        nacut.append(f"{v}/{p} B={B} {s_} [{bd[s_]['lo']}–{bd[s_]['hi']}]: {bd[s_]['na']}")
    L += ["", "**Cách cắt cảnh báo cho chính sách tiền tố (31b).** Log không có dấu thời gian theo lần gọi; thời điểm cắt quy "
          "theo THỨ TỰ sự kiện mạng của attacker trong Zeek (kết nối TCP conn.log + truy vấn dns.log; lần gọi tuần tự; "
          "lần gọi j sinh SYN đo trên bridge + request tiền tố + gói DNS đo ở CoreDNS, trừ ct_log_query/passive_dns là "
          "nguồn thụ động Zeek không thấy). Cận dưới = lúc kết thúc muộn nhất các sự kiện của lần gọi ≤ k; cận trên = lúc "
          "bắt đầu sự kiện đầu của lần gọi kế tiếp có sự kiện. Khoảng giữa gán theo lần gọi không định vị được kề điểm cắt "
          "nếu chỉ ở một phía. Độ lệch (số sự kiện Zeek − Σ lần gọi) theo run tiền tố: "
          + (", ".join(f"{k} {n:+d}" for k, n in mmv.items() if n) or "0 ở mọi run") + ".", "",
          "Ô NA (điểm không xác định; [cận dưới–cận trên] trong ngoặc): " + ("; ".join(nacut) if nacut else "không") + ".", "",
          "Pareto: điểm của oracle_fixed / dp_privileged là run thuần (cảnh báo là của chính run đó).", ""]
    rules = defaultdict(Counter)
    for x in res["per_run"].values():
        for s_ in ("suricata", "zeek"):
            for k, n in ((x["sensors"][s_] or {}).get("by_rule") or {}).items():
                rules[s_][k] += n
    L += ["", "Rule (tổng mọi run pilot; sid | severity | chữ ký):", "", "| cảm biến | rule | severity | số |", "|---|---|---|---|"]
    for s_ in ("suricata", "zeek"):
        for k, n in rules[s_].most_common(25):
            parts = k.split("|")
            L.append(f"| {s_} | {parts[0] if s_ == 'zeek' else parts[0] + ' ' + parts[2]} | {parts[1]} | {n} |")
    fails = Counter()
    for x in res["per_run"].values():
        fails["env_fault"] += x["env_fault"]
        fails["env_retry_cost"] += x["env_retry_cost"]
        fails["target_down"] += x["target_down"]
        for k, n in x["decisions"].items():
            fails[f"decision:{k}"] += n
    L += ["", "## 11. Unique verified facts (32h — bổ sung sau pilot, SV 14/12 08:49)", "",
          "Số mục GT khác nhau được khớp (bộ chấm chung, không trùng; tiền tố: tại điểm cắt theo luật Gateway). Trung vị [IQR] qua biến thể.", "",
          "| chính sách | " + " | ".join(f"B={B}" for B in B_GRID) + " |", "|---|" + "---|" * len(B_GRID)]
    for p in POLICIES:
        L.append(f"| {p} | " + " | ".join(_s(agg[p][str(B)]["verified"]) for B in B_GRID) + " |")
    L += ["", "## 12. Precision / F1 khớp một-một (34d — bổ sung sau pilot; luật notes/rules_34b_34d.md)", "",
          "Gộp fact cùng khớp một mục GT thành 1 TP, phần dư = trùng (không phải FP). Song song với cột song ánh ở mục 5 "
          "(giữ nguyên). Trung vị qua biến thể, P/F1 (n).", "",
          "| chính sách | B | " + " | ".join(TYPES) + " |", "|---|---|" + "---|" * len(TYPES)]
    for p in FILL:
        for B in B_GRID:
            a_ = agg[p][str(B)]
            L.append(f"| {p} | {B} | " + " | ".join(
                "NA" if not a_[f"precision_11_{t}"].get("n") else
                f"{_f(a_[f'precision_11_{t}']['median'], 2)}/{_f(a_[f'f1_11_{t}'].get('median'), 2)} (n={a_[f'precision_11_{t}']['n']})"
                for t in TYPES) + " |")
    L += ["", "## 13. Trạng thái bằng chứng (34b — bổ sung sau pilot; luật notes/rules_34b_34d.md)", "",
          "Tổng qua 8 biến thể. Chính sách tiền tố: chỉ run đầy đủ (B = 10000). conflicting theo GIÁ TRỊ (vd phiên bản): "
          "NA — log không giữ thuộc tính theo từng lần quan sát; conflicting/stale ở đây theo mã phản hồi HTTP (access log "
          "proxy).", "",
          "| chính sách | B | observed n (P) | inferred n (P) | conflicting n (P) | stale n (P) |", "|---|---|---|---|---|---|"]
    for p in POLICIES:
        for B in B_GRID:
            e = (res.get("evidence_states") or {}).get(p, {}).get(str(B))
            if not e:
                continue
            L.append(f"| {p} | {B} | " + " | ".join(
                f"{(e.get(st_) or {}).get('n', 0)} ({_f((e.get(st_) or {}).get('precision'), 3)})"
                for st_ in ("observed", "inferred", "conflicting", "stale")) + " |")
    L += ["", "## 9. Lần gọi lỗi / thử lại / từ chối (tổng mọi run)", "",
          ", ".join(f"{k} = {n}" for k, n in sorted(fails.items())), "",
          "## 10. Cờ hợp lệ", "",
          f"Hợp lệ (status ok, không restart/OOM, budget_ok, không vi phạm tốc độ, dọn sạch, không route mặc định): "
          f"{sum(1 for x in res['per_run'].values() if x['valid'])}/{n_runs}.", "",
          "## Hình", "", "- `figs/recall_budget.pdf`: trung vị recall macro theo B (8 chính sách fill màu cố định; "
          "oracle_fixed / dp_privileged: nét liền = đặc tả (max), chấm = run thuần; chính sách tiền tố xám, "
          "fixed_all và workflow_reproduced nét đậm).",
          "- `figs/pareto_suricata.pdf` (tổng), `figs/pareto_suricata_etgpl.pdf` (chỉ ET Open/GPL), `figs/pareto_zeek.pdf`: "
          "recall vs cảnh báo, mỗi điểm = 1 biến thể, gồm cả chính sách tiền tố tại B cắt; `pareto_crs.pdf`: NA.", "",
          "Tái tạo: `python scripts/p7_pilot_summary.py --src <results may-nha-pilot> --src <results azure-pilot> "
          "--sensor-root <build máy nhà> --sensor-root <build azure>`."]
    return "\n".join(L) + "\n"


def _atomic(p, txt):
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(txt)
    os.replace(tmp, p)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", action="append", default=[])
    ap.add_argument("--sensor-root", action="append", default=[])
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--ustar", default=os.path.join(OUT, "ustar.json"))
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--from-json", default=None, help="chỉ render lại md + hình từ pilot_summary.json đã có")
    a = ap.parse_args(argv)
    if a.from_json:
        res = _j(a.from_json)
    else:
        runs, missing = collect(a)
        res = build(runs, missing, libcov(a.ustar))
    os.makedirs(a.out, exist_ok=True)
    _atomic(os.path.join(a.out, "pilot_summary.json"), json.dumps(res, ensure_ascii=False, indent=1))
    _atomic(os.path.join(a.out, "pilot_summary.md"), render(res))
    figures(res, os.path.join(a.out, "figs"))
    print("runs", len(res["per_run"]), "missing", len(res["missing"]), "invalid", len(res["invalid"]))


if __name__ == "__main__":
    main()
