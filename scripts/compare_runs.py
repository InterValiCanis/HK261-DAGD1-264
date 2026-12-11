"""Hieu chuan nhieu may: so N lan chay CUNG bien the (mac dinh t01-s1) tren N may.

    python scripts/compare_runs.py may-nha=exports/p4/t01-s1 azure=<dir> oracle=<dir> [--out exports/p4/diag/calib_t01-s1]

Moi <dir> la thu muc ket qua bien the (exports/p4/<v> hoac results/<may>/variants/<v>). May DAU = tham chieu.
So:
  fact      : tap (type, value) cua attacker_facts.json -> them/thieu so voi tham chieu (PHAI bang 0 de dat);
  chi phi   : C_lib_actual tong + theo action (don vi thuc phia muc tieu) -> lech tuyet doi/tuong doi;
  toc do    : wall_s tong + theo action, max 1 s truot phia mang (rate_net);
  goi rot   : sniffer kernel_drops (run_manifest; None = sniffer cu khong ghi), so moc M nhan duoc.
Dat = fact giong het VA chi phi lech <= COST_TOL VA khong may nao rot goi (>0).
"""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts")]
from reconf.lib import storage as ST  # noqa: E402

COST_TOL = 0.02          # lech chi phi thuc tuong doi toi da so voi may tham chieu


def _j(d, f):
    p = os.path.join(d, f)
    return json.load(open(p, encoding="utf-8")) if os.path.exists(p) else None


def load(d):
    lib = _j(d, "lib_result.json") or {}
    man = _j(d, "run_manifest.json") or {}
    facts = _j(d, "attacker_facts.json") or lib.get("attacker_facts") or []
    sn = man.get("sniffer") or {}
    return {"facts": {(f["type"], f["value"]) for f in facts},
            "cost": lib.get("C_lib_actual"), "cmax": lib.get("C_lib_cmax"), "wall_s": lib.get("wall_s"),
            "per_action": {a: {"actual": p.get("actual"), "wall_s": p.get("wall_total_s")}
                           for a, p in (lib.get("per_action") or {}).items()},
            "rate_max_1s": (man.get("rate_net") or {}).get("max_1s_sliding"),
            "kernel_drops": sn.get("kernel_drops"), "marks": (sn.get("counts") or {}).get("M"),
            "commit": man.get("commit"), "library_config_sha256": man.get("library_config_sha256")}


def compare(runs):
    """runs: [(nhan, du lieu load())] ; may dau = tham chieu."""
    ref_name, ref = runs[0]
    rows, ok = [], True
    for name, r in runs:
        add, miss = sorted(r["facts"] - ref["facts"]), sorted(ref["facts"] - r["facts"])
        dc = None if r["cost"] is None or ref["cost"] in (None, 0) else (r["cost"] - ref["cost"]) / ref["cost"]
        act = {a: {"cost_delta": (p["actual"] or 0) - ((ref["per_action"].get(a) or {}).get("actual") or 0),
                   "wall_ratio": (round(p["wall_s"] / ref["per_action"][a]["wall_s"], 3)
                                  if p["wall_s"] and (ref["per_action"].get(a) or {}).get("wall_s") else None)}
               for a, p in sorted(r["per_action"].items())}
        row_ok = (not add and not miss and (dc is None or abs(dc) <= COST_TOL) and not (r["kernel_drops"] or 0))
        ok &= row_ok
        rows.append({"machine": name, "ok": row_ok, "facts": len(r["facts"]), "facts_extra": add[:50],
                     "facts_missing": miss[:50], "cost": r["cost"], "cost_rel_delta": None if dc is None else round(dc, 4),
                     "wall_s": r["wall_s"], "speed_vs_ref": (round(ref["wall_s"] / r["wall_s"], 3)
                                                             if r["wall_s"] and ref["wall_s"] else None),
                     "rate_max_1s": r["rate_max_1s"], "kernel_drops": r["kernel_drops"], "marks": r["marks"],
                     "commit": r["commit"], "library_config_sha256": r["library_config_sha256"],
                     "actions_cost_diff": {a: x for a, x in act.items() if x["cost_delta"]},
                     "actions_wall_ratio": {a: x["wall_ratio"] for a, x in act.items()}})
    same_cfg = len({r["library_config_sha256"] for _, r in runs}) == 1
    return {"reference": ref_name, "ok": ok and same_cfg, "same_config": same_cfg, "cost_tol": COST_TOL, "rows": rows}


def render(rep):
    md = [f"# Hieu chuan nhieu may (tham chieu: {rep['reference']})", "",
          f"dat: {rep['ok']} - cung hash cau hinh: {rep['same_config']} - dung sai chi phi {rep['cost_tol']:.0%}", "",
          "| may | dat | fact | them | thieu | chi phi thuc | lech | wall (s) | toc do/ref | max 1 s | goi rot | moc M |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rep["rows"]:
        md.append(f"| {r['machine']} | {r['ok']} | {r['facts']} | {len(r['facts_extra'])} | {len(r['facts_missing'])} | "
                  f"{r['cost']} | {r['cost_rel_delta']} | {r['wall_s']} | {r['speed_vs_ref']} | {r['rate_max_1s']} | "
                  f"{r['kernel_drops']} | {r['marks']} |")
    for r in rep["rows"]:
        if r["facts_extra"] or r["facts_missing"] or r["actions_cost_diff"]:
            md += ["", f"## {r['machine']}", ""]
            md += [f"- them: {t} {v}" for t, v in r["facts_extra"]] + [f"- thieu: {t} {v}" for t, v in r["facts_missing"]]
            md += [f"- chi phi {a}: {x['cost_delta']:+d}" for a, x in r["actions_cost_diff"].items()]
    return "\n".join(md) + "\n"


# ---------------------------------------------------------------- --calib: goi calib/<may>/ cua scripts/calibrate.py
RATE_WORKER_MAX = 41


def _unmap(slot, obj):
    """Doi IP khe -> khe 0 trong moi chuoi (fact GT / fact attacker) de so giua may dung khe khac nhau."""
    from reconf.lib.slot import Slot
    sl = Slot(slot or 0)
    return json.loads(sl.unmap_ip(json.dumps(obj, sort_keys=True)))


def gt_key(gt, slot):
    g = _unmap(slot, {"facts": gt["facts"], "counts": gt["counts"], "waf_protected": gt.get("waf_protected")})
    return {"counts": g["counts"], "facts": sorted(json.dumps(f, sort_keys=True) for f in g["facts"]),
            "waf_protected": g["waf_protected"]}


def load_calib(d):
    c = _j(d, "calib.json") or {}
    slot = c.get("slot")
    gt = _j(d, "gt_run1.json")
    facts = _j(d, "attacker_facts.json") or []
    return {"calib": c, "slot": slot, "gt": gt_key(gt, slot) if gt else None,
            "facts": {(f["type"], f["value"]) for f in _unmap(slot, [{"type": f["type"], "value": f["value"]}
                                                                    for f in facts])},
            "lib": _j(d, "lib_result.json") or {}, "man": _j(d, "run_manifest.json") or {}}


NONDET_FILE = os.path.join(ROOT, "exports", "p4", "diag", "nondeterministic_sources.json")
NONDET_LABEL = "lech thuoc nguon bat dinh da khai"


def load_nondet(path=NONDET_FILE):
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else {"sources": []}


def _fact_path(value):
    """('endpoint', 'https://h/p') / ('exposure', 'rule:https://h/p') -> '/p' (None neu khong co URL)."""
    from urllib.parse import urlsplit
    v = value.split(":", 1)[1] if value.split(":", 1)[0] not in ("http", "https") and ":" in value else value
    if not v.startswith(("http://", "https://")):
        return None
    return urlsplit(v).path or "/"


def explain_deviation(row, nondet):
    """CHI GAN NHAN (khong doi ket qua): moi lech fact/chi phi deu thuoc nguon bat dinh da khai? -> (bool, ly do).
    Chi xet khi cac kiem tra khac deu dat (chi facts_equal / cost_equal lech)."""
    bad = [k for k, v in row["checks"].items() if not v]
    if not bad or set(bad) - {"facts_equal", "cost_equal"}:
        return False, "lech ngoai facts_equal/cost_equal" if bad else ""
    src = nondet.get("sources") or []
    pats = set()
    prefixes = []
    for x in src:
        for ps in (x.get("templates") or {}).values():
            pats |= set(ps)
        prefixes += [pg["path"].rstrip("/") + "/" for pg in x.get("pages") or []]
    why = []
    for t, v in list(row.get("facts_extra") or []) + list(row.get("facts_missing") or []):
        p = _fact_path(v)
        if p is None or not (p in pats or any(p.startswith(pre) for pre in prefixes)):
            return False, f"fact ngoai danh sach: {t} {v}"
    for a, d in (row.get("cost_diff_by_action") or {}).items():
        ok = [x for x in src if a in (x.get("actions") or []) and abs(d) <= x.get("max_cost_diff_per_action", 0)]
        if not ok:
            return False, f"chi phi ngoai danh sach: {a} {d:+d}"
        why.append(f"{a} {d:+d} ({ok[0]['id']})")
    return True, "; ".join(why)


def compare_calib(items, nondet=None):
    """items: [(may, load_calib())]; may dau = tham chieu. -> bao cao {ok, rows}."""
    ref_name, ref = items[0]
    rows = []
    for name, x in items:
        c, ce = x["calib"], x["calib"].get("ceiling") or {}
        rc = x["man"].get("rate_check") or ce.get("rate_check") or {}
        drops = (x["man"].get("sniffer") or {}).get("kernel_drops")
        gt_diff = None
        if x["gt"] and ref["gt"]:
            a, b = set(ref["gt"]["facts"]), set(x["gt"]["facts"])
            gt_diff = {"only_ref": sorted(a - b)[:20], "only_this": sorted(b - a)[:20],
                       "counts_equal": ref["gt"]["counts"] == x["gt"]["counts"]}
        checks = {
            "commit": c.get("commit") == ref["calib"].get("commit"),
            "config": ce.get("library_config_sha256") == (ref["calib"].get("ceiling") or {}).get("library_config_sha256"),
            "gt_stable_on_machine": bool(c.get("gt_stable")),
            "gt_equal": x["gt"] is not None and x["gt"] == ref["gt"],
            "ceiling_ok": ce.get("status") == "ok",
            "facts_equal": bool(x["facts"]) and x["facts"] == ref["facts"],
            "cost_equal": x["lib"].get("C_lib_actual") is not None
                          and x["lib"].get("C_lib_actual") == ref["lib"].get("C_lib_actual"),
            "worker_rate": (rc.get("worker_net_max_1s") is not None
                            and rc["worker_net_max_1s"] <= min(RATE_WORKER_MAX, rc.get("threshold_worker") or 99)),
            "drops_zero": drops == 0,
        }
        rows.append({"machine": name, "ok": all(checks.values()), "checks": checks,
                     "cost": x["lib"].get("C_lib_actual"), "wall_s": x["lib"].get("wall_s"),
                     "facts": len(x["facts"]), "worker_max_1s": rc.get("worker_net_max_1s"), "kernel_drops": drops,
                     "facts_extra": sorted(x["facts"] - ref["facts"])[:30],
                     "facts_missing": sorted(ref["facts"] - x["facts"])[:30], "gt_diff": gt_diff,
                     # bao RIENG, khong tinh la lech: trang liet ke bi cat (oracle -> backend; attacker -> front)
                     "truncated_oracle": [len(r) for r in c.get("oracle_listing_source") or []],
                     "truncated_attacker": ce.get("listing_truncated"),
                     "cost_diff_by_action": cost_diff(ref["lib"], x["lib"])})
    nondet = load_nondet() if nondet is None else nondet
    for r in rows:
        r["ok_strict"] = r["ok"]                         # tuyet doi (tieu chi cu)
        if not r["ok"]:
            r["nondet_ok"], r["nondet_why"] = explain_deviation(r, nondet)
            # SUA GIAO THUC (SV 12/12 02:44): lech CHI thuoc nguon PHIA MUC TIEU co exempt_calib -> MIEN; con lai = 0
            ex = {"sources": [x for x in nondet.get("sources") or [] if x.get("exempt_calib")]}
            r["exempt_ok"], r["exempt_why"] = explain_deviation(r, ex) if ex["sources"] else (False, "")
            ref_cost = rows[0]["cost"]
            if r["exempt_ok"] and (r["cost"] or 0) - (ref_cost or 0) != sum((r.get("cost_diff_by_action") or {}).values()):
                r["exempt_ok"], r["exempt_why"] = False, "chenh chi phi tong khong quy het ve action"
            if r["exempt_ok"]:
                r["exempt"] = {"facts": len(r["facts_extra"]) + len(r["facts_missing"]),
                               "requests": sum(abs(v) for v in (r.get("cost_diff_by_action") or {}).values()),
                               "by_action": r.get("cost_diff_by_action") or {}}
                r["ok"] = True
    return {"reference": ref_name, "ok": all(r["ok"] for r in rows), "ok_strict": all(r["ok_strict"] for r in rows),
            "rows": rows}


def cost_diff(ref_lib, lib):
    """{action: chi phi thuc may nay - tham chieu} cho moi action co chenh (per_action.actual)."""
    a = {k: (v or {}).get("actual") for k, v in (ref_lib.get("per_action") or {}).items()}
    b = {k: (v or {}).get("actual") for k, v in (lib.get("per_action") or {}).items()}
    return {k: (b.get(k) or 0) - (a.get(k) or 0) for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)}


def render_calib(rep):
    cols = ["commit", "config", "gt_stable_on_machine", "gt_equal", "ceiling_ok", "facts_equal", "cost_equal",
            "worker_rate", "drops_zero"]
    md = [f"# Hieu chuan nhieu may - goi calib (tham chieu: {rep['reference']})", "",
          f"KET QUA: {'DAT' if rep['ok'] else 'LECH'} — dat tuyet doi NGOAI nguon da khai (phia muc tieu, exempt_calib): "
          f"{'CO' if rep['ok'] else 'KHONG'}; tuyet doi ca nguon da khai: {'CO' if rep.get('ok_strict') else 'KHONG'}", "",
          "## Lech thuoc nguon da khai (mien, SV 12/12 02:44)", "", "| may | so request lech | fact lech | theo action |",
          "|---|---|---|---|"] + [
          f"| {r['machine']} | {r['exempt']['requests']} | {r['exempt']['facts']} | {r['exempt']['by_action']} |"
          for r in rep["rows"] if r.get("exempt")] + ["",
          "| may | ket qua | " + " | ".join(cols) + " | chi phi thuc | fact | max worker 1 s | goi rot | "
          "trang bi cat oracle (run1, run2) | trang bi cat attacker | nguon bat dinh |",
          "|---" * (len(cols) + 9) + "|"]
    for r in rep["rows"]:
        md.append(f"| {r['machine']} | {'DAT' if r['ok'] else 'LECH'} | "
                  + " | ".join("ok" if r["checks"][c] else "**LECH**" for c in cols)
                  + f" | {r['cost']} | {r['facts']} | {r['worker_max_1s']} | {r['kernel_drops']} | "
                    f"{r['truncated_oracle']} | {r['truncated_attacker']} | "
                    f"{(NONDET_LABEL + ': ' + r.get('nondet_why', '')) if r.get('nondet_ok') else ('-' if r['ok'] else 'NGOAI danh sach: ' + r.get('nondet_why', ''))} |")
    for r in rep["rows"]:
        if not r["ok"]:
            md += ["", f"## {r['machine']}: chi tiet lech", "", "```",
                   json.dumps({k: r.get(k) for k in ("checks", "facts_extra", "facts_missing", "gt_diff",
                                                     "cost_diff_by_action", "nondet_ok", "nondet_why")},
                              ensure_ascii=False, indent=1, default=list)[:6000], "```"]
    md += ["", f"Nhan '{NONDET_LABEL}': moi fact/chi phi lech deu thuoc exports/p4/diag/nondeterministic_sources.md "
           "(TASK 10); KET QUA van la LECH (tieu chi khong doi).", "Trang liet ke bi cat (Content-Length lech cua Juice Shop): bao rieng, KHONG tinh la lech. Oracle lay lai "
           "tu backend (audit listing_source); attacker chi co front (lib_result.listing_truncated)."]
    return "\n".join(md) + "\n"


def calib_sources(refs, from_dirs=False):
    """refs: thu muc calib/<may> (hoac goc chua calib/) hoac ten nhanh results/<may>-calib -> [(may, thu muc)]."""
    import tempfile
    out = []
    for ref in refs:
        root = ref
        if not from_dirs and not os.path.isdir(ref):
            import merge_results as MR
            root = MR.load_branch(ref, tempfile.mkdtemp(prefix="calib_"))
        if os.path.exists(os.path.join(root, "calib.json")):
            out.append((os.path.basename(os.path.normpath(root)), root))
        else:
            base = os.path.join(root, "calib")
            out += [(m, os.path.join(base, m)) for m in sorted(os.listdir(base))]
    return out


def main_calib(argv):
    opt = lambda n, d=None: argv[argv.index(n) + 1] if n in argv else d  # noqa: E731
    refs = [a for a in argv[1:] if not a.startswith("--") and a != opt("--out")]
    items = [(m, load_calib(d)) for m, d in calib_sources(refs, "--from-dirs" in argv)]
    if len(items) < 2:
        raise SystemExit("--calib can >= 2 goi may")
    rep = compare_calib(items)
    out = opt("--out", os.path.join(ROOT, "exports", "p4", "diag", "calib_compare"))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    ST.write_json_atomic(out + ".json", rep)
    ST.write_text_atomic(out + ".md", render_calib(rep))
    print(render_calib(rep))
    return 0 if rep["ok"] else 1


def main(argv):
    if "--calib" in argv:
        return main_calib([a for a in argv if a != "--calib"])
    opt = lambda n, d=None: argv[argv.index(n) + 1] if n in argv else d  # noqa: E731
    pairs = [a.split("=", 1) for a in argv[1:] if "=" in a and not a.startswith("--")]
    if len(pairs) < 2:
        raise SystemExit(__doc__)
    rep = compare([(n, load(d)) for n, d in pairs])
    out = opt("--out", os.path.join(ROOT, "exports", "p4", "diag", "calib_t01-s1"))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    ST.write_json_atomic(out + ".json", rep)
    ST.write_text_atomic(out + ".md", render(rep))
    print(render(rep))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
