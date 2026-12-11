"""P4 tren range-v2: dung bien the (tXX, seed), oracle GT (chinh + relaxed + waf_protected), do phu route Q6,
[chay het thu vien action (fixed_all), do chi phi thuc tung action, cham recall kha dat], [test tien to fixed], don sach.

    python scripts/p4_run.py gt  t01:1 t01:2 ...          # chi GT
    python scripts/p4_run.py lib t01:1 ... [--prefix]     # GT + chay het thu vien (+ test tien to)
    ... [--slot k] [--mode full|ceiling]                   # khe cach ly k (reconf.lib.slot); ceiling: tat Suricata
    Mac dinh FAIL-FAST: run nao status != ok -> dung ca lo, in traceback, exit 1 (--keep-going de tat).
Ket qua: exports/p4/<tXX>-s<N>/{gt.json, gt_relaxed.json, gt_audit.jsonl, coverage_oracle.json,
         lib_log.jsonl, lib_result.json, prefix.json}; tong hop exports/p4/variants.json
C: < 6 GB -> DUNG.
"""
import json, os, shutil, sys, time
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from v2 import generate as gen  # noqa: E402
from v2 import coverage as COV  # noqa: E402
from v2.gt import routes as R  # noqa: E402
from v2.gt.routes import pattern_regex, normalize_route  # noqa: E402
import pilot_v2 as PV  # noqa: E402
import gt_oracle  # noqa: E402
from reconf.lib import hostenv as HE  # noqa: E402
from reconf.lib import inventory as INV, library as L, resources as RS, runner as RN, score as SC, storage as ST  # noqa: E402
from reconf.lib.slot import Slot  # noqa: E402
from reconf.gateway.audit import AuditLog  # noqa: E402

ANCHORS = HE.anchor_path()            # neo cua MAY nay (gitignore); neo cu duoc theo doi: chi doc

EXP = os.path.join(ROOT, "exports", "p4")
SLOT = Slot(0)                    # configure_slot(k): moi ten/IP/thu muc cua run theo khe


def configure_slot(k):
    global SLOT
    SLOT = Slot(k)
    RN.configure(SLOT)
    gt_oracle.configure(SLOT)
    return SLOT


def variants_path(sl=None):
    sl = sl or SLOT
    return os.path.join(EXP, "variants.json") if not sl.k else os.path.join(EXP, "slots", f"s{sl.k}", "variants.json")
MIN_FREE_C_GB = 6
B_INF = 10 ** 9


def sh(args, check=True, **kw):
    return PV.sh(args, check=check, **kw)


def wait_healthy(m, t0, timeout=900):
    """Thoi diem healthy cua TUNG endpoint (giay tu compose up) + job seed WordPress exit 0."""
    pending = {(e["fqdn"], e["port"], e["scheme"]) for e in m["endpoints"]}
    first, seeds = {}, [s["container"] for s in m["sidecars"] if s["kind"] == "wp_seed"]
    while time.monotonic() - t0 < timeout:
        for fq, port, scheme in sorted(pending):
            st = PV.http_status(fq, port, "/", scheme, prober=SLOT.c("prober"))
            if st is not None and st not in (502, 503, 504):
                pending.discard((fq, port, scheme))
                first[f"{scheme}://{fq}:{port}"] = round(time.monotonic() - t0, 1)
        done = True
        for c in seeds:
            state = sh(["docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", c], check=False).stdout.split()
            if state[:1] != ["exited"]:
                done = False
            elif state[1] != "0":
                raise RuntimeError(f"{c} exit {state[1]}")
        if not pending and done:
            return first
        time.sleep(1)
    raise RuntimeError(f"khong healthy sau {timeout}s: con {sorted(pending)}")


def coverage_q6(m, gt, out, start, until):
    """Q6: mau so = route endpoint GT chinh (da chuan hoa); tu so = route oracle cham (log proxy + Zeek + log app)."""
    origins = [R.origin_key(o) for o in R.origins(m)]
    recs = PV.collect_records(m, out, start, until)
    touched = COV.touched_set(recs, origins)
    pats = defaultdict(set)
    sample = {}
    for f in gt["facts"]:
        if f["type"] == "endpoint":
            a = f["attributes"]
            pats[a["origin"]].add(a["route"])
            sample[(a["origin"], a["route"])] = a["sample_path"]
    got = defaultdict(set)
    for meth, o, r in touched:
        if meth == "GET":
            got[o].add(r)
    miss = []
    raw = defaultdict(set)
    for meth, scheme, host, port, target in recs:
        raw[normalize_route(target)].add(f"{scheme}://{host}:{port}")     # sample_path GT da che ngay ({date})
    total = covered = 0
    for o, routes in pats.items():
        for r in sorted(routes):
            total += 1
            rx = pattern_regex(r)
            if any(rx.match(x) for x in got.get(o, ())):
                covered += 1
                continue
            sp = sample.get((o, r))
            seen_at = sorted(raw.get(normalize_route(sp), set())) if sp else []
            reason = ("chuan_hoa_khong_khop" if o in seen_at else
                      "log_ghi_origin_khac:" + ",".join(seen_at) if seen_at else "khong_co_dong_log")
            miss.append({"origin": o, "route": r, "sample_path": sp, "reason": reason,
                         "normalized_sample": normalize_route(sp) if sp else None})
    return {"covered": covered, "total": total, "ratio": round(covered / total, 4) if total else None,
            "missed": miss}


def variant_row(m):
    s = gen.summary(m)
    tls = sorted({e["fqdn"] for e in m["endpoints"] if e["scheme"] == "https"})
    return {"apps": s["apps"], "app_list": s["app_list"], "hosts_vhosts": s["hosts_vhosts"],
            "nonstandard_ports": s["nonstandard_ports"], "tls_hosts": tls, "front_ips": s["front_ips"],
            "position": sorted(list(x) for x in gen.position_vector(m)), "draw": m["draw"]}


def disk_guard():
    """Rang buoc: o C: < MIN_FREE_C_GB thi DUNG (kiem truoc MOI action, khong chi dau run)."""
    c = PV.free_c_gb()
    return f"DUNG: C: con {c} GB" if c < MIN_FREE_C_GB else None


def compose_names(cf):
    return sh(["docker", "compose", "-f", cf, "ps", "-a", "--format", "{{.Name}}"], check=False).stdout.split()


def container_states(names=None):
    """RestartCount / OOMKilled / ExitCode / Status cho container (mac dinh: moi container cua khe hien tai)."""
    if names is None:
        names = slot_containers()
    out = {}
    if not names:
        return out
    r = sh(["docker", "inspect", "-f", "{{.Name}}|{{.RestartCount}}|{{.State.OOMKilled}}|{{.State.ExitCode}}|"
            "{{.State.Status}}"] + list(names), check=False)
    for ln in r.stdout.splitlines():
        p = ln.strip().lstrip("/").split("|")
        if len(p) == 5 and p[1].isdigit():
            out[p[0]] = {"restarts": int(p[1]), "oom_killed": p[2] == "true", "exit_code": int(p[3]), "status": p[4]}
    return out


def slot_containers(sl=None):
    """Container cua khe: tien to v2_/v2s<k>_ + cam bien range_ids/range_zeek(_s<k>). Loc chinh xac (regex ^...)."""
    sl = sl or SLOT
    out = []
    for flt in (f"name=^{sl.prefix}", f"name=^{sl.ids}$", f"name=^{sl.zeek}$"):
        out += sh(["docker", "ps", "-a", "--filter", flt, "--format", "{{.Names}}"], check=False).stdout.split()
    return sorted(set(out))


def validity(states):
    """Run KHONG HOP LE (M4) neu bat ky container nao restart > 0 hoac OOMKilled."""
    bad = {n: s for n, s in states.items() if s["restarts"] > 0 or s["oom_killed"]}
    return ("invalid_m4" if bad else "ok"), bad


def rate_observed(log):
    """Kiem toc do THUC moi lan goi action: max cua so truot 1 s phia mang <= nguong (worker R+1; Nuclei 2R+1, ngoai le
    da khai bao - reconf.lib.library.rate_threshold); phia client (worker) <= R+1. Tra so do + danh sach vi pham."""
    ex = [e for e in log if e["decision"] == "ok"]
    out = {"limit": L.RATE_LIMIT, "threshold_worker": L.rate_threshold("cd_generic"),
           "threshold_nuclei": L.rate_threshold(L.NUCLEI_RATE_ACTIONS[0]), "nuclei_actions": list(L.NUCLEI_RATE_ACTIONS),
           "worker_net_max_1s": None, "nuclei_net_max_1s": None, "client_max_1s": None, "violations": []}
    for e in ex:
        r = e.get("rate") or {}
        thr = L.rate_threshold(e["action"], r.get("limit"))
        key = "nuclei_net_max_1s" if e["action"] in L.NUCLEI_RATE_ACTIONS else "worker_net_max_1s"
        for k, v in ((key, r.get("net_max_1s")), ("client_max_1s", r.get("client_max_1s"))):
            if v is not None:
                out[k] = max(out[k] or 0, v)
        nm, cm = r.get("net_max_1s"), r.get("client_max_1s")
        if (nm is not None and nm > thr) or (cm is not None and cm > L.rate_threshold("cd_generic", r.get("limit"))):
            out["violations"].append({"i": e["i"], "action": e["action"], "target": e["target"], "net_max_1s": nm,
                                      "client_max_1s": cm, "threshold": thr})
    out["net_max_1s"] = max(v for v in (out["worker_net_max_1s"], out["nuclei_net_max_1s"], 0) if v is not None)
    return out


def summarize_log(log, res, stop=None):
    """Tom tat log mot run (thu vien hoac chinh sach): chi phi, so lan goi, kiem c_max / toc do theo action."""
    res["stop"] = stop
    res["rate_limit"] = L.RATE_LIMIT
    res["library_config_sha256"] = L.library_config_sha256()
    res["nuclei_allowlist_sha256"] = RS.nuclei_allowlist_sha256()
    res["order"] = list(L.ORDER)
    res["rate_observed"] = rate_observed(log)
    ex = [e for e in log if e["decision"] == "ok"]
    res["C_lib_actual"] = sum(e["actual"] for e in ex)
    res["C_lib_cmax"] = sum(e["c_max"] for e in ex)
    res["n_invocations"] = len(ex)
    per = defaultdict(lambda: {"n": 0, "actual": 0, "c_max": 0, "max_ratio": 0.0, "violations": 0,
                               "wall": [], "first": None})
    for e in ex:
        p = per[e["action"]]
        p["n"] += 1
        p["actual"] += e["actual"]
        p["c_max"] += e["c_max"]
        p["max_ratio"] = max(p["max_ratio"], e["target_units"] / e["c_max"] if e["c_max"] else 0)
        p["violations"] += int(e["target_units"] > e["c_max"])
        p["wall"].append(e["wall_s"])
        nm = (e.get("rate") or {}).get("net_max_1s")
        if nm is not None:
            p["rate_net_max_1s"] = max(p.get("rate_net_max_1s") or 0, nm)
            p["rate_threshold"] = L.rate_threshold(e["action"], (e.get("rate") or {}).get("limit"))
        if p["first"] is None:
            p["first"] = {"target": e["target"], "c_max": e["c_max"], "target_units": e["target_units"],
                          "measure": e["measure"], "client_sent": e["client_sent"]}
    for p in per.values():
        w = sorted(p.pop("wall"))
        p["wall_median_s"] = w[len(w) // 2]
        p["wall_total_s"] = round(sum(w), 1)
    res["per_action"] = {a: per[a] for a in L.ORDER if a in per}
    res["not_run"] = [a for a in L.ORDER if a not in per]
    return res


def score_state(out, st, edir, res):
    """Cham recall (strict / relaxed, Q3 doi xung) trang thai attacker + ghi attacker_facts/attacker_relaxed."""
    gt = json.load(open(os.path.join(out, "gt.json"), encoding="utf-8"))
    rel = json.load(open(os.path.join(out, "gt_relaxed.json"), encoding="utf-8"))
    # Q3 doi xung: strict (relaxed_exists trung tinh) / relaxed (GT relaxed + fact relaxed_exists)
    res["recall_main"], _, _ = SC.recall(gt, st.facts, relaxed_facts=st.relaxed_facts, mode="strict")
    res["recall_relaxed"], _, _ = SC.recall(rel, st.facts, relaxed_facts=st.relaxed_facts, mode="relaxed")
    res["relaxed_found"] = SC.relaxed_found(rel, gt, st.facts, st.relaxed_facts)
    res["unreachable_main"] = SC.unreachable(gt, st.facts, st)
    res["listing_truncated"] = listing_truncated_report(st)
    res["attacker_facts"] = dict(Counter(t for t, _ in st.facts))
    ST.write_json_atomic(os.path.join(edir, "attacker_facts.json"),
                         [{"type": k[0], "value": k[1], "step": v["step"], "action": v["action"],
                           "attrs": v["attrs"]} for k, v in sorted(st.facts.items())], indent=None)
    ST.write_json_atomic(os.path.join(edir, "attacker_relaxed.json"),
                         [{"type": k[0], "value": k[1], "step": v["step"], "action": v["action"],
                           "attrs": v["attrs"]} for k, v in sorted(st.relaxed_facts.items())], indent=None)
    return res


def run_library(out, m, edir, prefix=False):
    roe = m["roe"]
    res = {}
    work = os.path.join(out, "attack")
    with RN.Lab(ROOT, out, m, work) as lab:
        res["attacker_routes"] = lab.routes().strip().splitlines()
        res["attacker_no_default_route"] = "default" not in "\n".join(res["attacker_routes"])
        st = L.State(m["domain"], m["dns"]["ip"], roe["allow_cidrs"], L.deny_ips_of(m))
        logp = os.path.join(edir, "lib_log.jsonl")
        if os.path.exists(logp):
            os.remove(logp)
        ap = os.path.join(edir, "lib_audit.jsonl")             # chuoi bam quyet dinh; neo ghi sau run (P8)
        if os.path.exists(ap):
            os.remove(ap)
        audit = AuditLog(ap, anchor_path=ANCHORS, read_anchor_paths=HE.anchor_read_paths())
        t0 = time.monotonic()
        log, spent, stop = RN.run_policy(lab, st, m, B_INF, "fixed", log_path=logp, guard=disk_guard, audit=audit)
        res["audit_anchor"] = audit.anchor(f"p4:{os.path.basename(edir)}:{os.path.basename(ap)}")
        res["audit_anchor"]["path"] = os.path.relpath(ap, ROOT).replace(os.sep, "/")
        if stop and stop.startswith("DUNG"):
            raise RuntimeError(stop)
        res["wall_s"] = round(time.monotonic() - t0, 1)
        res["timing"] = RN.timing_summary(log, res["wall_s"])
        summarize_log(log, res, stop)
        score_state(out, st, edir, res)
        if prefix:
            res["prefix"] = prefix_test(lab, m, log, edir)
        res["tool_containers"] = container_states([RN.ATTACKER, RN.HEALTH, RN.SINK, RN.SNIFFER])
    return res


def first_divergence(full_ex, small_ex):
    """Action dau tien ma lan chay nho khac lan chay day du (cung vi tri): khac new_facts / state / trang crawl."""
    for a, b in zip(full_ex, small_ex):
        diff = [f for f in ("action", "target", "new_facts", "state_digest", "pages_digest") if a.get(f) != b.get(f)]
        if diff:
            pa = {tuple(x) for x in (a.get("pages_digest") or [])}
            pb = {tuple(x) for x in (b.get("pages_digest") or [])}
            return {"i": a["i"], "action": a["action"], "target": a["target"], "fields": diff,
                    "facts_only_full": sorted(map(list, {tuple(x) for x in a["new_facts"]} -
                                                  {tuple(x) for x in b["new_facts"]}))[:20],
                    "facts_only_small": sorted(map(list, {tuple(x) for x in b["new_facts"]} -
                                                   {tuple(x) for x in a["new_facts"]}))[:20],
                    "pages_only_full": sorted(map(list, pa - pb))[:20], "pages_only_small": sorted(map(list, pb - pa))[:20],
                    "state_full": a.get("state_digest"), "state_small": b.get("state_digest")}
    return None


def _evidence(key, x, y):
    """Bang chung PHIA MUC TIEU cho 2 quan sat khac nhau cua CUNG mot request."""
    ev = []
    if key[0] in ("http", "passive", "finding"):
        if x[3] or y[3]:
            ev.append("short")                     # than ngan hon Content-Length da khai
        if x[2] != y[2]:
            ev.append("body_hash")
        if x[0] != y[0]:
            ev.append("status")
    elif key[0] == "dns":
        ev.append("dns_answer")
    elif key[0] == "port":
        ev.append("port_state")
    elif key[0] == "tls":
        ev.append("tls_cert")
    return ev


def prefix_verdict(full_ex, small_ex, pref_facts, small_facts):
    """Test tien to CO DIEU KIEN (P4 muc 2):
      - chuoi (action, target) va chuoi request cua run nho phai TRUNG tien to cua run B_max cho toi quan sat khac
        nhau dau tien;
      - quan sat khac nhau dau tien (cung request) phai co BANG CHUNG phia muc tieu (short / hash than / status /
        ban ghi DNS / trang thai cong / cert) -> DAT co dieu kien, ghi vi tri + request + bang chung;
      - khong co quan sat nao khac nhau -> fact phai BANG NHAU TUYET DOI;
      - moi khac biet KHONG co bang chung phia muc tieu -> TRUOT."""
    def fail(reason, **kw):
        return {"ok": False, "mode": "fail", "reason": reason, **kw}

    for a, b in zip(full_ex, small_ex):
        where = {"i": a["i"], "action": a["action"], "target": a["target"]}
        if (a["action"], a["target"]) != (b["action"], b["target"]):
            return fail("action_sequence_differs", at=where, small=[b["action"], b["target"]])
        oa, ob = a.get("obs"), b.get("obs")
        if oa is None or ob is None:
            return fail("no_observations", at=where)
        for j, (x, y) in enumerate(zip(oa, ob)):
            if x[0] != y[0]:
                return fail("request_differs_without_target_evidence", at=where, j=j, full=x, small=y)
            if x[1] != y[1]:
                ev = _evidence(x[0], x[1], y[1])
                if not ev:
                    return fail("observation_differs_without_target_evidence", at=where, j=j, full=x, small=y)
                return {"ok": True, "mode": "target_divergence", "at": where, "j": j, "request": x[0],
                        "full_obs": x[1], "small_obs": y[1], "evidence": ev}
        if len(oa) != len(ob):
            return fail("request_count_differs_without_target_evidence", at=where, n_full=len(oa), n_small=len(ob))
    if pref_facts != small_facts:
        return fail("facts_differ_without_observation_difference",
                    only_prefix=sorted(map(list, pref_facts - small_facts))[:20],
                    only_small=sorted(map(list, small_facts - pref_facts))[:20])
    return {"ok": True, "mode": "exact"}


def listing_truncated_report(st):
    """Trang liet ke attacker nhan bi cat (moi run): so lan + chi tiet. Bao rieng, KHONG tinh la lech."""
    pages = [{"origin": k, "path": p, **v} for (k, p), v in sorted(st.listing_truncated.items())]
    return {"n": len(pages), "pages": pages}


def prefix_test(lab, m, full_log, edir):
    """fixed o B nho: chuoi action = tien to cua log B_max, fact = hop fact tien to tuong ung."""
    ex_full = [e for e in full_log if e["decision"] == "ok"]
    c_lib = sum(e["actual"] for e in ex_full)
    out = []
    for frac in (0.2, 0.05):
        b = int(c_lib * frac)
        st = L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"], L.deny_ips_of(m))
        plog = os.path.join(edir, f"prefix_log_{frac}.jsonl")
        if os.path.exists(plog):
            os.remove(plog)
        log, spent, stop = RN.run_policy(lab, st, m, b, "fixed", guard=disk_guard, log_path=plog)
        if stop and stop.startswith("DUNG"):
            raise RuntimeError(stop)
        ex = [e for e in log if e["decision"] == "ok"]
        k = len(ex)
        seq_ok = [(e["action"], e["target"]) for e in ex] == [(e["action"], e["target"]) for e in ex_full[:k]]
        pref_facts = set()
        for e in ex_full[:k]:
            pref_facts |= {tuple(x) for x in e["new_facts"]}
        got = set(st.facts)
        out.append({"B": b, "frac": frac, "executed": k, "spent": spent, "stop": stop, "sequence_is_prefix": seq_ok,
                    "facts_equal": got == pref_facts, "n_facts": len(got), "n_prefix_facts": len(pref_facts),
                    "only_small": sorted(map(list, got - pref_facts))[:20],
                    "only_prefix": sorted(map(list, pref_facts - got))[:20],
                    "first_divergence": first_divergence(ex_full[:k], ex),
                    "verdict": prefix_verdict(ex_full[:k], ex, pref_facts, got)})
    ST.write_json_atomic(os.path.join(edir, "prefix.json"), out)
    return out


def archived(v):
    """Ban luu tru nguyen trang cua bien the (exports/p4/archive/<v>_*/ARCHIVE.md) -> duong dan, khong co -> None."""
    import glob
    hits = sorted(glob.glob(os.path.join(EXP, "archive", f"{v}_*", "ARCHIVE.md")))
    return os.path.dirname(hits[-1]) if hits else None


def lib_verdict(lib):
    """Run thu vien hop le khi: chi phi moi lan goi <= c_max VA toc do thuc <= nguong (worker R+1, Nuclei 2R+1)."""
    if any(p["violations"] for p in lib["per_action"].values()):
        return "invalid_cost"
    if lib["rate_observed"]["violations"]:
        return "invalid_rate"
    return "ok"


def nuclei_preflight():
    """Moi thu muc nhom trong NUCLEI_ALLOW_DIR chi chua template co trong allowlist, sha256 khop (raise neu khong)."""
    from reconf.actions import nuclei_guard as NG
    return {g: len(NG.verify_templates(os.path.join(RS.NUCLEI_ALLOW_DIR, g), RS.nuclei_allowed(g)))
            for g in sorted(RS.nuclei_allowlist()["groups"])}


def manifest_extra(res):
    """Them vao run_manifest.json: dinh danh run + kiem toc do theo tung action (max cua so truot 1 s, nguong)."""
    lb = res.get("library") or {}
    ro = lb.get("rate_observed") or {}
    return {"variant": f"{res['template']}-s{res['seed']}", "mode": res.get("mode"), "slot": res.get("slot"),
            "manifest_sha256": res.get("manifest_sha256"), "commit": PV.sh(["git", "-C", ROOT, "rev-parse", "HEAD"],
                                                                         check=False).stdout.strip(),
            "library_config_sha256": lb.get("library_config_sha256"),
            "nuclei_allowlist_sha256": lb.get("nuclei_allowlist_sha256"),
            "audit_anchor": lb.get("audit_anchor"), "timing": lb.get("timing"),
            "rate_check": {k: ro.get(k) for k in ("limit", "threshold_worker", "threshold_nuclei", "nuclei_actions",
                                                  "worker_net_max_1s", "nuclei_net_max_1s", "client_max_1s",
                                                  "violations")},
            "rate_per_action": {a: {"net_max_1s": p.get("rate_net_max_1s"), "threshold": p.get("rate_threshold")}
                                for a, p in (lb.get("per_action") or {}).items()}}


def one(tid, seed, lib=False, prefix=False, mode="full", work=None, export_dir=None, run_tag=None):
    """work(out, m, edir) -> dict: thay chay het thu vien bang viec khac tren CUNG lab (vd. chinh sach p7_run);
    ket qua vao res["library"] (cung khoa tom tat -> manifest/kiem toc do nhu thu vien). export_dir: thu muc ket qua."""
    sl = SLOT
    res = {"template": tid, "seed": seed, "free_c_gb_before": PV.free_c_gb(), "slot": sl.k, "mode": mode}
    if res["free_c_gb_before"] < MIN_FREE_C_GB:
        res["status"] = f"DUNG: C: con {res['free_c_gb_before']} GB"
        return res
    if lib or work:                            # fail-fast: allowlist Nuclei phai khop hash TRUOC khi dung lab
        res["nuclei_templates"] = nuclei_preflight()
    # thu muc build RIENG moi lan chay (che do + thoi diem; hoac run_tag / RECON_RUN_TAG): khong de len log run khac
    tag = run_tag or os.environ.get("RECON_RUN_TAG") or f"{mode}-{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}"
    out, m, h = gen.build(tid, seed, slot=sl, mode=mode, run_tag=tag)
    res["manifest_sha256"] = h
    res["variant"] = variant_row(m)
    res["sensors"] = gen.sensors_for(m, mode)
    edir = export_dir or sl.export_dir(EXP, f"{tid}-s{seed}")
    arch = None if export_dir else archived(f"{tid}-s{seed}")
    if arch:                                   # bien the co ban luu tru: chay lai ghi thu muc RIENG, khong de ban cu
        edir = os.path.join(EXP, "reruns", f"{tid}-s{seed}_{time.strftime('%Y%m%dT%H%M%S')}")
        res["rerun_of_archive"] = os.path.relpath(arch, ROOT).replace(os.sep, "/")
    res["export_dir"] = os.path.relpath(edir, ROOT).replace(os.sep, "/")
    res["build_dir"] = os.path.relpath(out, ROOT).replace(os.sep, "/")
    os.makedirs(edir, exist_ok=True)
    cf = os.path.join(out, "docker-compose.yml")
    try:
        t0 = time.monotonic()
        sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"])
        sh(["docker", "run", "-d", "--name", sl.c("prober"), "--cap-drop", "NET_RAW", *HE.user_args(), "-v", os.path.join(ROOT, "scripts") + ":/w:ro",
            "--network", sl.net, "--ip", sl.role_ip("prober"), "--dns", m["dns"]["ip"], RN.PYIMG, "sleep", "infinity"])
        res["health_first_s"] = wait_healthy(m, t0)
        res["startup_s"] = round(time.monotonic() - t0, 1)
        time.sleep(30)
        mem = PV.stats(cf)
        res["ram_mib_total"] = round(sum(mem.values()), 1)
        res["ram_mib"] = mem
        res["no_default_route"] = "default" not in sh(["docker", "exec", sl.c("prober"), "ip", "route"]).stdout
        res["warmup"] = PV.warm_up(m, sl.c("prober"))   # truoc mark0: ngoai do phu/chi phi; app da ghi log ngay
        sh(["docker", "rm", "-f", sl.c("prober")], check=False)
        mark0 = PV.log_marks(out)
        gt, audit_path = gt_oracle.run(out)
        time.sleep(15)
        mark1 = PV.log_marks(out)
        rel = json.load(open(os.path.join(out, "gt_relaxed.json"), encoding="utf-8"))
        res["gt_counts"] = gt["counts"]
        res["gt_relaxed_counts"] = rel["counts"]
        res["relaxed_added"] = rel["relaxed_added"]
        res["waf_protected"] = gt["waf_protected"]["counts"]
        res["oracle"] = gt["oracle"]
        cov = coverage_q6(m, gt, out, mark0, mark1)
        res["coverage_oracle"] = {k: cov[k] for k in ("covered", "total", "ratio")}
        res["coverage_missed"] = cov["missed"]
        for f in ("gt.json", "gt_relaxed.json", "gt_audit.jsonl"):
            shutil.copy(os.path.join(out, f), edir)
        ST.write_json_atomic(os.path.join(edir, "coverage_oracle.json"), cov)
        if work is not None:
            r = work(out, m, edir)
            res["library"] = r
            ST.write_json_atomic(os.path.join(edir, "policy_result.json"), r)
        elif lib:
            r = run_library(out, m, edir, prefix=prefix)
            res["library"] = r
            ST.write_json_atomic(os.path.join(edir, "lib_result.json"), r)
        res["status"] = "ok"
        if lib or work is not None:
            res["status"] = lib_verdict(res["library"])
    except Exception as ex:  # noqa: BLE001
        import traceback
        res["status"] = "error"
        res["error"] = traceback.format_exc()[-2500:] + (getattr(ex, "stderr", "") or "")[-800:]
        res["traceback"] = traceback.format_exc() + (getattr(ex, "stderr", "") or "")
    finally:
        names = sorted(set(compose_names(cf)) | set(slot_containers(sl)))
        states = container_states(names)          # MOI container cua run: muc tieu, proxy, sidecar, dns, cam bien
                                                  # (range_ids, range_zeek), prober/oracle
        states.update((res.get("library") or {}).get("tool_containers") or {})
        res["containers"] = states
        res["restarts"] = {n: x["restarts"] for n, x in states.items() if x["restarts"]}
        res["oom_killed"] = sorted(n for n, x in states.items() if x["oom_killed"])
        v, bad = validity(states)
        if "DUNG" in str(res.get("error", "")) and res.get("status") == "error":
            res["status"] = "DUNG: C: duoi nguong trong run"
        if res.get("status") == "ok" and v != "ok":
            res["status"] = v                      # restart/OOM trong run -> KHONG HOP LE (M4), phai chay lai
            res["invalid"] = bad
        sh(["docker", "rm", "-f", sl.c("prober"), gt_oracle.NAME, RN.ATTACKER, RN.SNIFFER], check=False)
        td0 = time.monotonic()
        sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)
        try:                                     # log cam bien/proxy do container root ghi (Linux) -> ve user may chu
            res["reclaimed"] = HE.reclaim(out)
        except PermissionError as ex:
            res["reclaim_error"] = str(ex)[-400:]
        res["teardown_s"] = round(time.monotonic() - td0, 1)
        left = slot_containers(sl)
        nets = sh(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.split()
        res["clean"] = not left and sl.net not in nets and sl.backend not in nets
        res["left"] = left
        try:                                     # canh bao cam bien theo nguon (health/oracle/prober bi loai)
            eve = os.path.join(out, "suricata", "logs", "eve.json")
            res["sensor_alerts_by_source"] = RN.split_alerts_by_source(ST.read_lines(eve)) if os.path.exists(eve) else {}
            res["sensor_alerts_policy"] = res["sensor_alerts_by_source"].get("attacker", 0)
            res["sensor_alerts_unknown"] = RN.unknown_source_alerts(ST.read_lines(eve)) if os.path.exists(eve) else []
        except Exception as ex:  # noqa: BLE001
            res["sensor_alerts_by_source"] = {"error": str(ex)[:300]}
        try:                                     # chinh sach luu tru (a)-(d): sau compose down, log da dong
            res["storage"] = ST.finalize_run(out, extra=manifest_extra(res))
            shutil.copy(os.path.join(out, ST.MANIFEST), edir)        # bieu do toc do theo giay di cung ket qua
        except Exception as ex:  # noqa: BLE001
            res["storage"] = {"error": str(ex)[:300]}
        res["free_c_gb_after"] = PV.free_c_gb()
    return res


def run_batch(pairs, mode, prefix=False, fail_fast=True, runner=None, path=None, run_mode="full"):
    """Chay tuan tu. fail_fast (mac dinh): run nao status != ok thi DUNG CA LO, in traceback day du, tra ma 1."""
    runner = runner or one
    path = path or variants_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    allres = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else []
    done = []
    for tid, seed in pairs:
        print(f"== {tid} s{seed} ({mode})", flush=True)
        kw = {"mode": run_mode} if run_mode != "full" else {}
        inv = os.path.join(os.path.dirname(path), "run_inventory.jsonl")      # P8: hach toan MOI run da khoi dong
        rid = INV.new_run_id(f"{tid}-s{seed}")
        INV.start(inv, rid, "library_fixed" if mode == "lib" else "gt_oracle", tid, f"{tid}-s{seed}", mode=run_mode)
        try:
            r = runner(tid, seed, lib=(mode == "lib"), prefix=prefix and (tid, seed) == ("t01", 1), **kw)
        except BaseException as ex:            # loi ngoai one() (Ctrl-C, bug) van duoc hach toan
            INV.end(inv, rid, "error", error=repr(ex)[:300])
            raise
        INV.end(inv, rid, r.get("status"), oom_killed=r.get("oom_killed"), restarts=r.get("restarts"))
        brief = {k: r.get(k) for k in ("status", "startup_s", "ram_mib_total", "no_default_route", "clean", "gt_counts",
                                       "relaxed_added", "waf_protected", "coverage_oracle", "restarts", "error")}
        if r.get("library"):
            lb = r["library"]
            brief["lib"] = {k: lb.get(k) for k in ("C_lib_actual", "C_lib_cmax", "n_invocations", "wall_s", "not_run")}
            brief["lib"]["macro_main"] = lb["recall_main"]["macro"]
            brief["lib"]["macro_relaxed"] = lb["recall_relaxed"]["macro"]
            brief["lib"]["listing_truncated"] = (lb.get("listing_truncated") or {}).get("n")
            brief["lib"]["violations"] = {a: p["violations"] for a, p in lb["per_action"].items() if p["violations"]}
        print(json.dumps(brief, default=str), flush=True)
        done.append((tid, seed, r.get("status")))
        if r.get("status") == "ok" and r.get("rerun_of_archive"):   # chay lai bien the da luu tru: so rieng
            rp = os.path.join(os.path.dirname(path), "reruns.json")
            old = json.load(open(rp, encoding="utf-8")) if os.path.exists(rp) else []
            ST.write_json_atomic(rp, old + [r])
        elif r.get("status") == "ok":          # run loi KHONG ghi de dong da do cua bien the trong variants.json
            allres = [x for x in allres if (x["template"], x["seed"]) != (tid, seed)] + [r]
            ST.write_json_atomic(path, sorted(allres, key=lambda x: (x["template"], x["seed"])))
        if r.get("status") != "ok":            # run hong/khong hop le: luu DAY DU (container, restart, OOM, traceback)
            fp = path.replace("variants.json", "variants_failed.json")
            old = json.load(open(fp, encoding="utf-8")) if os.path.exists(fp) else []
            ST.write_json_atomic(fp, old + [dict(r, failed_at=time.strftime("%Y-%m-%dT%H:%M:%S"))])
        if r.get("status") != "ok" and (fail_fast or str(r.get("status", "")).startswith("DUNG")):
            print(f"!! FAIL-FAST: {tid} s{seed} status={r.get('status')} -> dung ca lo", file=sys.stderr, flush=True)
            print(r.get("traceback") or r.get("error") or "(khong co traceback)", file=sys.stderr, flush=True)
            return 1, done
    return (0 if all(d[2] == "ok" for d in done) else 1), done


def _opt(argv, name, default):
    return argv[argv.index(name) + 1] if name in argv else default


def main():
    argv = sys.argv
    mode = argv[1]
    k = int(_opt(argv, "--slot", 0))
    run_mode = _opt(argv, "--mode", "full")
    if run_mode not in gen.MODES:
        raise SystemExit(f"--mode {run_mode} khong thuoc {gen.MODES}")
    vals = {_opt(argv, "--slot", None), _opt(argv, "--mode", None)}
    args = [a for a in argv[2:] if not a.startswith("--") and a not in vals]
    pairs = [(a.split(":")[0], int(a.split(":")[1])) for a in args]
    configure_slot(k)
    os.makedirs(EXP, exist_ok=True)
    rc, _ = run_batch(pairs, mode, prefix="--prefix" in argv, fail_fast="--keep-going" not in argv, run_mode=run_mode)
    sys.exit(rc)


if __name__ == "__main__":
    main()
