"""TASK 36(e)(f) — phân tích sau phản biện (đã xem dữ liệu); (f) là THĂM DÒ. Offline trên log vòng 2, không chạy lab.

(e) U*_DAG(B): ILP của p7_ustar (cùng w, cùng lần gọi, cùng c(e)) + ràng buộc tiên quyết mức LẦN GỌI:
    với mỗi nhóm tiên quyết G của lần gọi e:  x_e <= Σ_{p∈G} x_p   (AND giữa các nhóm, OR trong nhóm).
    Nhóm dựng từ exports/p4/action_dag.json + target/observed_facts trong lib_log (không dùng GT):
      ports_*(ip)            : một lần gọi quan sát ('ip', ip)
      http_probe(o)          : một ports_* trên IP của o (IP literal, hoặc IP trong fact service quan sát được);
                               nếu host là tên: một lần gọi quan sát ('domain_dns', host)
      tls_san(h:p)/vhost_enum(ip:p): tên -> quan sát domain_dns; IP -> ports_* trên IP
      action cấp origin      : http_probe(o) (live_origin)
      js_link_extract(o)     : + crawl_* trên o (js_url)
      extracted_verify(o)    : + một trong robots_sitemap / crawl_* / js_link_extract / openapi_probe trên o
      cd_tech_specific(o)    : + một lần gọi trên o quan sát được fact technology
      dirlist_expand(o)      : + crawl_* hoặc cd_* trên o (listing_dir)
    Nhóm rỗng (không có bên sản xuất trong log) -> coi như thoả (đếm riêng "nhom_rong"); ROE gốc (domain, CIDR) không cần.
    Mọi lần gọi c(e) <= B đều vào ILP (kể cả lần gọi không phủ mục GT nào, vì có thể là tiên quyết).
(f) best_fixed_dev theo bao đóng tiên quyết, LOTO theo topology, trên log vòng 2 + GT v3 (lợi ích biên như
    p7_policy_tables.gains nhưng chấm bằng GT v3 chấm được, giống U*):
      lợi ích action a = Σ lợi ích biên các lần gọi của a; bao đóng cl(a) = action tiên quyết (đệ quy) theo action_dag
      (mỗi tài nguyên consumes bắt buộc -> producer có tỉ số tốt nhất); dựng chuỗi tham lam: chọn a có
      lợi ích(a) / (chi phí(a) + chi phí các action thuộc cl(a) chưa có trong chuỗi) lớn nhất, chèn cl(a) còn thiếu
      (thứ tự tô-pô) rồi a. Bất biến (kiểm): chuỗi chứa >= 1 action sản xuất mỗi loại GT khác rỗng; mọi action có
      tiên quyết đều đứng sau ít nhất một producer của mỗi tài nguyên nó cần.
    Ước lượng V(B) bằng mô phỏng tiền tố trên log vòng 2 của biến thể: chạy lần lượt action theo chuỗi, mỗi action
    = mọi lần gọi của nó trong log (thứ tự log) mà tiên quyết mức lần gọi (như e) đã thoả; dừng ở lần gọi đầu tiên
    spent + c_max > B (luật Gateway prefix_k). Cùng mô phỏng cho chuỗi best_fixed_dev hiện hành (đối chiếu pilot).
    python scripts/t36ef_dag.py [--src D:/round2_src] [--src429 D:/round2_429_src] -> exports/p7/ustar_dag.{md,json}
"""
import argparse
import json
import os
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from reconf.lib import storage as ST  # noqa: E402
import p7_ustar as U  # noqa: E402

LABEL = "phân tích sau phản biện (đã xem dữ liệu) — TASK 36(e)(f); (f) thăm dò"
OUT = os.path.join(ROOT, "exports", "p7", "ustar_dag")
B_GRID = U.B_GRID
ORIGIN_ACT = {"tech_fingerprint", "robots_sitemap", "crawl_shallow", "crawl_deep", "crawl_deep_large", "js_link_extract",
              "openapi_probe", "cd_generic", "cd_api", "cd_admin", "cd_backup_config", "cd_tech_specific", "nuclei_tech",
              "nuclei_exposure_info", "dirlist_expand", "extracted_verify"}
CRAWL = {"crawl_shallow", "crawl_deep", "crawl_deep_large"}
CAND = CRAWL | {"robots_sitemap", "js_link_extract", "openapi_probe"}
CD = {"cd_generic", "cd_api", "cd_admin", "cd_backup_config", "cd_tech_specific"}
PORTS = {"ports_web", "ports_web_alt", "ports_admin", "ports_top1000"}
# tiên quyết mức ACTION cho (f) (tài nguyên bắt buộc -> producer), theo action_dag.json + quy ước trên
ACT_REQ = {"ports": ({"ip"}, {"dns_brute_small", "dns_brute_large", "ip_sweep"}),
           "http": ({"port"}, PORTS)}


def _is_ip(h):
    return all(p.isdigit() for p in h.split(".")) and h.count(".") == 3


def _host(o):
    x = o.split("://", 1)[-1]
    return x.rsplit(":", 1)[0] if ":" in x else x


def calls_full(v, edir, base):
    """lần gọi ok của log + nhóm tiên quyết mức lần gọi."""
    w, calls, info = U.calls_of(v, edir, base)
    man = U._j(os.path.join(edir, "run_manifest.json"))
    um = U._unslot(man)
    rec = {}
    for line in open(os.path.join(edir, "lib_log.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        if r.get("decision") == "ok":
            rec[r.get("i")] = r
    obs = {c[0]: [(t, um(x)) for t, x in rec[c[0]].get("observed_facts") or []] for c in calls}
    tgt = {c[0]: um(str(c[2])) if c[2] is not None else "" for c in calls}
    act = {c[0]: c[1] for c in calls}
    prod = defaultdict(set)
    for i, fs in obs.items():
        for f in fs:
            prod[f].add(i)
    ports_on = defaultdict(set)
    for i, a in act.items():
        if a in PORTS:
            ports_on[tgt[i]].add(i)
    by_o = defaultdict(lambda: defaultdict(set))
    for i, a in act.items():
        by_o[tgt[i]][a].add(i)
    tech_on = defaultdict(set)
    for i, fs in obs.items():
        if any(t == "technology" for t, _ in fs):
            tech_on[tgt[i]].add(i)
    groups, empty = {}, 0
    for i, a in act.items():
        g = []
        t = tgt[i]
        if a in PORTS:
            g.append(prod.get(("ip", t), set()))
        elif a == "http_probe":
            h = _host(t)
            if _is_ip(h):
                g.append(ports_on.get(h, set()))
            else:
                g.append(prod.get(("domain_dns", h), set()))
                ips = {x.split(":")[0] for (ty, x) in obs[i] if ty == "service"}
                if ips:
                    g.append(set().union(*[ports_on.get(ip, set()) for ip in ips]))
        elif a in ("tls_san", "vhost_enum"):
            h = t.rsplit(":", 1)[0]
            g.append(ports_on.get(h, set()) if _is_ip(h) else prod.get(("domain_dns", h), set()))
        elif a in ORIGIN_ACT:
            g.append(by_o[t].get("http_probe", set()))
            if a == "js_link_extract":
                g.append(set().union(*[by_o[t].get(x, set()) for x in CRAWL]))
            elif a == "extracted_verify":
                g.append(set().union(*[by_o[t].get(x, set()) for x in CAND]))
            elif a == "cd_tech_specific":
                g.append(tech_on.get(t, set()) - {i})
            elif a == "dirlist_expand":
                g.append(set().union(*[by_o[t].get(x, set()) for x in CRAWL | CD]))
        keep = []
        for s in g:
            s = s - {i}
            if s:
                keep.append(s)
            else:
                empty += 1
        groups[i] = keep
    cmax = {c[0]: int(rec[c[0]].get("c_max") or c[3]) for c in calls}
    return w, calls, groups, info, {"nhom_rong": empty, "n_calls": len(calls)}, cmax


def solve_dag(w, calls, groups, B):
    import numpy as np
    from scipy.optimize import milp, LinearConstraint, Bounds
    from scipy.sparse import lil_matrix
    cs = [c for c in calls if c[3] <= B]
    ids = {c[0]: e for e, c in enumerate(cs)}
    items = sorted({i for c in cs for i in c[4] if i in w})
    ix = {i: k for k, i in enumerate(items)}
    ne, ni = len(cs), len(items)
    rows = []
    for c in cs:
        for g in groups[c[0]]:
            rows.append((ids[c[0]], [ids[p] for p in g if p in ids]))
    nr = ni + 1 + len(rows)
    n = ne + ni
    obj = np.zeros(n)
    for i, k in ix.items():
        obj[ne + k] = -w[i]
    A = lil_matrix((nr, n))
    for e, c in enumerate(cs):
        A[ni, e] = c[3]
        for i in c[4]:
            if i in ix:
                A[ix[i], e] = -1.0
    for k in range(ni):
        A[k, ne + k] = 1.0
    for r, (e, ps) in enumerate(rows):
        A[ni + 1 + r, e] = 1.0
        for p in ps:
            A[ni + 1 + r, p] -= 1.0
    lo = np.full(nr, -np.inf)
    hi = np.zeros(nr)
    hi[ni] = B
    cons = LinearConstraint(A.tocsr(), lo, hi)
    bounds = Bounds(np.zeros(n), np.ones(n))
    integ = np.concatenate([np.ones(ne), np.zeros(ni)])
    mi = milp(obj, constraints=cons, bounds=bounds, integrality=integ,
              options={"mip_rel_gap": 0.0, "time_limit": 600, "disp": False})
    val = -mi.fun if mi.x is not None else None
    dual = getattr(mi, "mip_dual_bound", None)
    dual = -dual if dual is not None else val
    chosen = [cs[e] for e in range(ne) if mi.x is not None and mi.x[e] > 0.5]
    return {"U": round(dual, 4) if dual is not None else None, "U_primal": round(val, 4) if val is not None else None,
            "gap": getattr(mi, "mip_gap", None), "status": mi.message, "n_calls": ne, "n_dag_rows": len(rows),
            "cost_used": sum(c[3] for c in chosen), "actions": sorted({c[1] for c in chosen})}


# ---------------------------------------------------------------- (f)
def gain_per_call(w, calls):
    """lợi ích biên: mục GT gán cho lần gọi SỚM NHẤT (thứ tự log) phủ nó."""
    seen, g = set(), {}
    for c in sorted(calls, key=lambda c: c[0]):
        new = {i for i in c[4] if i in w} - seen
        g[c[0]] = sum(w[i] for i in new)
        seen |= new
    return g


def action_req(dag):
    """action -> [tập producer] cho mỗi tài nguyên consumes BẮT BUỘC (bỏ mục 'tuy chon')."""
    prod = defaultdict(set)
    for n in dag["nodes"]:
        for p in n["produces"]:
            prod[p.split(":")[0]].add(n["id"])
    prod["live_origin"] = {"http_probe"}
    prod["open_port"] = set(PORTS)
    req = {}
    for n in dag["nodes"]:
        rs = []
        for c in n["consumes"]:
            if "tuy chon" in c:
                continue
            res = c.split(" ")[0]
            ps = prod.get(res, set()) - {n["id"]}
            if res == "domain_dns" and n["id"] == "http_probe":
                continue                                  # http_probe chạy được trên origin IP literal
            if ps:
                rs.append(ps)
        req[n["id"]] = rs
    req["extracted_verify"] = [{"http_probe"}, set(CAND)]
    req["ip_sweep"] = []
    return req


def closure(a, req, ratio, have):
    """các action tiên quyết còn thiếu của a (đệ quy), thứ tự tô-pô; producer chọn theo tỉ số tốt nhất."""
    out = []

    def need(x, stack):
        for ps in req.get(x, []):
            if ps & (have | set(out)):
                continue
            p = max(sorted(ps), key=lambda q: ratio.get(q, 0.0))
            if p in stack:
                continue
            need(p, stack | {p})
            if p not in out:
                out.append(p)
    need(a, {a})
    return out


def build_chain(stats, req, all_actions):
    """stats: {action: [(gain, cost)] theo biến thể dev} -> chuỗi tham lam theo bao đóng."""
    ratio = {a: sum(g / max(1, c) for g, c in v) / len(v) for a, v in stats.items() if v}
    gain = {a: sum(g for g, _ in v) / len(v) for a, v in stats.items()}
    cost = {a: sum(c for _, c in v) / len(v) for a, v in stats.items()}
    chain, have = [], set()
    while True:
        best, bk = None, 0.0
        for a in sorted(all_actions):
            if a in have or gain.get(a, 0) <= 0:
                continue
            cl = closure(a, req, ratio, have)
            k = gain[a] / max(1e-9, cost.get(a, 1) + sum(cost.get(x, 1) for x in cl))
            if k > bk:
                best, bk = a, k
        if best is None:
            break
        for x in closure(best, req, ratio, have) + [best]:
            if x not in have:
                chain.append(x)
                have.add(x)
    return chain


def invariant(chain, req, gt_types, dag):
    prod_t = defaultdict(set)
    for n in dag["nodes"]:
        for p in n["produces"]:
            prod_t[p.split(":")[0]].add(n["id"])
    prod_t["technology"] |= {"tech_fingerprint"}
    miss_type = [t for t in gt_types if not (prod_t.get(t, set()) & set(chain))]
    bad_order = []
    for k, a in enumerate(chain):
        for ps in req.get(a, []):
            if not (ps & set(chain[:k])):
                bad_order.append(a)
    return {"ok": not miss_type and not bad_order, "missing_types": miss_type, "prereq_violations": bad_order}


def simulate(chain, calls, groups, cmax, w, B):
    by_a = defaultdict(list)
    for c in sorted(calls, key=lambda c: c[0]):
        by_a[c[1]].append(c)
    done, cov, spent = set(), set(), 0
    for a in chain:
        for c in by_a.get(a, []):
            if not all(g & done for g in groups[c[0]]):
                continue
            if spent + cmax[c[0]] > B:
                return round(sum(w[i] for i in cov if i in w), 4), spent
            spent += c[3]
            done.add(c[0])
            cov |= set(c[4])
    return round(sum(w[i] for i in cov if i in w), 4), spent


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="D:/round2_src")
    ap.add_argument("--src429", default="D:/round2_429_src")
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    dag = U._j(os.path.join(ROOT, "exports", "p4", "action_dag.json"))
    ref = U._j(os.path.join(ROOT, "exports", "p7", "ustar.json"))["variants"]
    tables = U._j(os.path.join(ROOT, "exports", "p7", "policy_tables.json"))
    req = action_req(dag)
    D = {}
    for v in U.VARIANTS:
        srcs = [("vòng 2 gốc", os.path.join(a.src, v, "export"))]
        if os.path.isdir(os.path.join(a.src429, v, "export")):
            srcs.append(("vòng 2 chạy lại AIMD", os.path.join(a.src429, v, "export")))
        D[v] = []
        for lab, ed in srcs:
            w, calls, groups, info, gi, cmax = calls_full(v, ed, a.v3)
            D[v].append({"label": lab, "w": w, "calls": calls, "groups": groups, "info": info, "gi": gi, "cmax": cmax})
    res = {"label": LABEL, "e": {}, "f": {}}
    for v, rows in D.items():
        res["e"][v] = []
        for k, x in enumerate(rows):
            r0 = ref[v][k]
            assert r0["source"] == x["label"], (v, r0["source"], x["label"])
            out = {"source": x["label"], "groups": x["gi"], "B": {}}
            for B in B_GRID:
                s = solve_dag(x["w"], x["calls"], x["groups"], B)
                u0 = r0["B"][str(B)]["U"]
                s.update(U_noDAG=u0, delta=round(s["U"] - u0, 4) if s["U"] is not None else None)
                out["B"][str(B)] = s
                print(v, x["label"], B, "U_dag", s["U"], "U", u0, flush=True)
            res["e"][v].append(out)
    # (f): dev stats trên log "cuối" (t03: AIMD, như mẫu số U* của pilot)
    stats_v, gt_types = {}, {}
    for v, rows in D.items():
        x = rows[-1]
        g = gain_per_call(x["w"], x["calls"])
        st = defaultdict(lambda: [0.0, 0.0])
        for c in x["calls"]:
            st[c[1]][0] += g.get(c[0], 0.0)
            st[c[1]][1] += max(1, c[3])
        stats_v[v] = dict(st)
        gt_types[v] = sorted({t for (t, _) in x["w"]})
    all_actions = sorted({c[1] for rows in D.values() for c in rows[-1]["calls"]})
    topo = lambda v: v.split("-")[0]  # noqa: E731
    for v, rows in D.items():
        x = rows[-1]
        dev = [u for u in D if topo(u) != topo(v)]
        stats = defaultdict(list)
        for u in dev:
            for act_, gc in stats_v[u].items():
                stats[act_].append(tuple(gc))
        chain = build_chain(stats, req, all_actions)
        cur = tables["loto"][topo(v)]["best_fixed_dev_order"]
        inv = invariant(chain, req, gt_types[v], dag)
        inv_cur = invariant(cur, req, gt_types[v], dag)
        res["f"][v] = {"source": x["label"], "chain": chain, "invariant": inv, "current_chain": cur,
                       "current_invariant": inv_cur, "B": {}}
        for B in B_GRID:
            vc, sc = simulate(chain, x["calls"], x["groups"], x["cmax"], x["w"], B)
            v0, s0 = simulate(cur, x["calls"], x["groups"], x["cmax"], x["w"], B)
            res["f"][v]["B"][str(B)] = {"V_closure": vc, "spent_closure": sc, "V_current_sim": v0, "spent_current_sim": s0,
                                        "U_dag": res["e"][v][-1]["B"][str(B)]["U"]}
        print(v, "chain", chain[:10], inv["ok"], "cur_inv", inv_cur["ok"], flush=True)
    rat = U._j(os.path.join(ROOT, "exports", "p7", "ustar.json"))["ratios"]
    for v in res["f"]:
        for B in B_GRID:
            res["f"][v]["B"][str(B)]["V_pilot_best_fixed_dev"] = rat[v][str(B)]["V_best_fixed_dev"]
    ST.write_json_atomic(a.out + ".json", res)
    ST.write_text_atomic(a.out + ".md", render(res))


def _f(x):
    return "-" if x is None else f"{x:.4f}"


def render(r):
    md = ["# TASK 36(e)(f) — U* có ràng buộc tiên quyết DAG; best_fixed_dev theo bao đóng tiên quyết", "",
          f"> {r['label']}", "", "## (e) U*_DAG(B) so với U*(B) hiện hành (không DAG)", "",
          "| biến thể | nguồn | nhóm rỗng | " + " | ".join(f"U*_DAG({B}) / U* / Δ" for B in B_GRID) + " |",
          "|---|---|---|" + "---|" * len(B_GRID)]
    for v, rows in r["e"].items():
        for x in rows:
            md.append(f"| {v} | {x['source']} | {x['groups']['nhom_rong']}/{x['groups']['n_calls']} | " + " | ".join(
                f"{_f(x['B'][str(B)]['U'])} / {_f(x['B'][str(B)]['U_noDAG'])} / {_f(x['B'][str(B)]['delta'])}"
                for B in B_GRID) + " |")
    md += ["", "## (f) best_fixed_dev theo bao đóng tiên quyết (thăm dò; mô phỏng tiền tố trên log vòng 2)", "",
           "| biến thể | bất biến chuỗi mới | bất biến chuỗi hiện hành | " +
           " | ".join(f"B={B}: V_bao_đóng / V_hiện_hành(mô phỏng) / pilot" for B in B_GRID) + " |",
           "|---|---|---|" + "---|" * len(B_GRID)]
    for v, x in r["f"].items():
        iv, ic = x["invariant"], x["current_invariant"]
        md.append(f"| {v} | {'đạt' if iv['ok'] else 'KHÔNG: ' + str(iv)} | "
                  f"{'đạt' if ic['ok'] else 'không: thiếu loại ' + ','.join(ic['missing_types']) + '; sai tiên quyết ' + ','.join(sorted(set(ic['prereq_violations'])))} | "
                  + " | ".join(f"{_f(x['B'][str(B)]['V_closure'])} / {_f(x['B'][str(B)]['V_current_sim'])} / "
                               f"{_f(x['B'][str(B)]['V_pilot_best_fixed_dev'])}" for B in B_GRID) + " |")
    md += ["", "Chuỗi (bao đóng):", ""] + [f"- {v}: {' → '.join(x['chain'])}" for v, x in r["f"].items()]
    return "\n".join(md) + "\n"


if __name__ == "__main__":
    main()
