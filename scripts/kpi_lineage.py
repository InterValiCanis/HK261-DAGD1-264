"""TASK 30c: KPI lineage (Mô tả đề tài §IV: >= 95% fact có chuỗi nguồn gốc đầy đủ) — OFFLINE trên log run có sẵn.

    python scripts/kpi_lineage.py --round2 D:/round2_src [--round2-429 D:/round2_429_src]
                                  [--pilot <thư mục exports/p7/runs> ...] -> exports/kpi/lineage.{md,json}

Chuỗi của một fact f (attacker_facts.json = fact được chấm, đã qua bộ phân loại Q1), đối chiếu TỪNG cạnh:
  E1 fact -> action_id : f.step = i của một bản ghi log (lib_log / policy_log) có decision ok, cùng tên action, và
                         (f.type, f.value) nằm trong observed_facts ∪ new_facts của bản ghi đó.
  E2 action_id -> raw  : bản ghi log đó có raw digest obs_sha (sha256 của quan sát thô theo request, 16 hex) và obs_n > 0.
                         Quan sát thô KHÔNG lưu đĩa (chỉ digest, runner._log_row) -> cạnh này kiểm được sự CÓ MẶT của
                         digest, không tính lại được digest từ dữ liệu thô.
  E3 raw -> audit      : bản ghi audit (lib_audit / policy_audit) cùng i, và mọi trường chung (action, target, actual,
                         decision, new_facts, observed_facts, spent_after, ...) BẰNG bản ghi log; entry_hash đúng.
  Đóng (closure)       : AuditLog.verify() toàn chuỗi = True VÀ head + n_entries = neo ghi trong run_manifest.audit_anchor
                         (neo cũng nằm trong file anchors/<máy>.jsonl của máy chạy; bản sao trong manifest đã băm).
Fact đạt lineage = E1 ∧ E2 ∧ E3 ∧ closure của run. Tỉ lệ = fact đạt / fact được chấm. Run không có attacker_facts hoặc
không có log -> NA + lý do.
"""
import argparse
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.gateway.audit import AuditLog  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

OUT = os.path.join(ROOT, "exports", "kpi", "lineage")
HEX16 = re.compile(r"^[0-9a-f]{16}$")
SKIP = {"prev_hash", "entry_hash", "obs_n", "obs_sha", "timing", "wall_s", "measure", "gaps", "rate", "state_digest",
        "pages_digest", "env", "cap_hit", "target_down"}
KPI = 0.95


def _j(p):
    return json.load(open(p, encoding="utf-8"))


def _rows(p):
    return [json.loads(x) for x in open(p, encoding="utf-8") if x.strip()]


def check_run(d, kind):
    """d: thư mục chứa {lib|policy}_log.jsonl, {lib|policy}_audit.jsonl, attacker_facts.json, run_manifest.json."""
    pre = "lib" if kind == "round2" else "policy"
    logp, audp = os.path.join(d, f"{pre}_log.jsonl"), os.path.join(d, f"{pre}_audit.jsonl")
    fp, mp = os.path.join(d, "attacker_facts.json"), os.path.join(d, "run_manifest.json")
    missing = [os.path.basename(p) for p in (logp, audp, fp, mp) if not os.path.exists(p)]
    if missing:
        return {"dir": d, "na": "thiếu " + ", ".join(missing)}
    log = {r["i"]: r for r in _rows(logp)}
    aud = {r["i"]: r for r in _rows(audp)}
    facts = _j(fp)
    man = _j(mp)
    anc = man.get("audit_anchor") or {}
    al = AuditLog(audp)
    chain_ok = al.verify()
    n_aud = len(aud)
    anchor_ok = bool(anc) and anc.get("head") == al.head() and anc.get("n_entries") == n_aud
    closure = chain_ok and anchor_ok
    # E3 theo bản ghi
    e3 = {}
    for i, r in log.items():
        a = aud.get(i)
        if a is None:
            e3[i] = False
            continue
        common = [k for k in r if k in a and k not in SKIP]
        e3[i] = all(json.dumps(r[k], sort_keys=True) == json.dumps(a[k], sort_keys=True) for k in common) \
            and {"action", "target", "decision"} <= set(common)
    n = len(facts)
    c = {"E1": 0, "E2": 0, "E3": 0, "all": 0}
    fail = []
    for f in facts:
        r = log.get(f.get("step"))
        key = [f["type"], f["value"]]
        ok1 = bool(r) and r.get("decision") == "ok" and r.get("action") == f.get("action") and \
            (key in (r.get("observed_facts") or []) or key in (r.get("new_facts") or []))
        ok2 = ok1 and bool(HEX16.match(str(r.get("obs_sha") or ""))) and (r.get("obs_n") or 0) > 0
        ok3 = ok2 and e3.get(f.get("step"), False)
        c["E1"] += ok1
        c["E2"] += ok2
        c["E3"] += ok3
        good = ok3 and closure
        c["all"] += good
        if not good and len(fail) < 5:
            fail.append({"fact": f"{f['type']}|{f['value']}", "step": f.get("step"), "action": f.get("action"),
                         "E1": ok1, "E2": ok2, "E3": ok3, "closure": closure})
    return {"dir": d.replace(os.sep, "/"), "n_facts": n, "n_log": len(log), "n_audit": n_aud,
            "chain_ok": chain_ok, "anchor_ok": anchor_ok, "closure": closure,
            "E1": c["E1"], "E2": c["E2"], "E3": c["E3"], "lineage_ok": c["all"],
            "ratio": round(c["all"] / n, 4) if n else None, "na": None if n else "0 fact được chấm",
            "examples_fail": fail}


def collect(a):
    runs = []
    for base, label in ((a.round2, "vòng 2"), (a.round2_429, "vòng 2 AIMD")):
        if not base:
            continue
        for d in sorted(glob.glob(os.path.join(base, "*", "export"))):
            v = os.path.basename(os.path.dirname(d))
            runs.append(("round2", label, v, "library", d))
    for pb in a.pilot or []:
        for d in sorted(glob.glob(os.path.join(pb, "*", "*"))):
            if os.path.isdir(d):
                runs.append(("pilot", "pilot P7", os.path.basename(os.path.dirname(d)), os.path.basename(d), d))
    return runs


def _f(x):
    return "NA" if x is None else f"{x:.4f}".replace(".", ",")


def render(res):
    L = ["# KPI lineage (TASK 30c) — Mô tả đề tài §IV: ≥ 95% fact có chuỗi nguồn gốc đầy đủ", "",
         *([f"> {res['note']}", ""] if res.get("note") else []),
         "Chuỗi: fact → action_id (E1) → raw digest obs_sha (E2) → bản ghi audit (E3) + đóng chuỗi (verify + neo trong "
         "run_manifest). Quan sát thô chỉ lưu dưới dạng digest (không lưu thân) — E2 kiểm sự có mặt của digest, không "
         "tính lại được từ dữ liệu thô.", ""]
    for g, x in res["groups"].items():
        L.append(f"- **{g}**: {x['n_runs']} run ({x['n_na']} NA), fact đạt {x['ok']}/{x['n']} = **{_f(x['ratio'])}**; "
                 f"run có tỉ lệ < 95%: {x['n_below']}; run chuỗi audit hỏng/neo lệch: {x['n_bad_closure']}.")
    L.append(f"- **Tổng**: fact đạt {res['total']['ok']}/{res['total']['n']} = **{_f(res['total']['ratio'])}** "
             f"(KPI ≥ {KPI}: {'ĐẠT' if (res['total']['ratio'] or 0) >= KPI else 'CHƯA'}).")
    L += ["", "| nhóm | biến thể | run | fact | E1 | E2 | E3 | verify | neo | tỉ lệ |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in res["runs"]:
        if r.get("na") and not r.get("n_facts"):
            L.append(f"| {r['group']} | {r['variant']} | {r['run']} | NA: {r['na']} |||||||")
            continue
        L.append(f"| {r['group']} | {r['variant']} | {r['run']} | {r['n_facts']} | {r['E1']} | {r['E2']} | {r['E3']} | "
                 f"{'ok' if r['chain_ok'] else 'HỎNG'} | {'ok' if r['anchor_ok'] else 'LỆCH'} | {_f(r['ratio'])} |")
    fails = [e for r in res["runs"] for e in r.get("examples_fail") or []]
    if fails:
        L += ["", "## Ví dụ fact không đạt (tối đa 5/run)", ""] + [f"- `{e}`" for e in fails[:40]]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--round2")
    ap.add_argument("--round2-429", dest="round2_429")
    ap.add_argument("--pilot", action="append")
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--note", default=None, help="ghi chú phạm vi (vd ảnh chụp pilot giữa chừng)")
    a = ap.parse_args(argv)
    res = {"kpi": KPI, "runs": [], "groups": {}, "note": a.note}
    for kind, group, v, run, d in collect(a):
        r = check_run(d, kind)
        r.update(group=group, variant=v, run=run)
        res["runs"].append(r)
    for g in sorted({r["group"] for r in res["runs"]}):
        rs = [r for r in res["runs"] if r["group"] == g]
        n = sum(r.get("n_facts") or 0 for r in rs)
        ok = sum(r.get("lineage_ok") or 0 for r in rs)
        res["groups"][g] = {"n_runs": len(rs), "n_na": sum(1 for r in rs if r.get("ratio") is None), "n": n, "ok": ok,
                            "ratio": round(ok / n, 4) if n else None,
                            "n_below": sum(1 for r in rs if r.get("ratio") is not None and r["ratio"] < KPI),
                            "n_bad_closure": sum(1 for r in rs if r.get("n_facts") and not r.get("closure"))}
    n = sum(x["n"] for x in res["groups"].values())
    ok = sum(x["ok"] for x in res["groups"].values())
    res["total"] = {"n": n, "ok": ok, "ratio": round(ok / n, 4) if n else None}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    ST.write_json_atomic(a.out + ".json", res)
    ST.write_text_atomic(a.out + ".md", render(res))
    print(json.dumps({g: {k: x[k] for k in ("n_runs", "n", "ok", "ratio", "n_below", "n_bad_closure")}
                      for g, x in res["groups"].items()}, ensure_ascii=False), res["total"])


if __name__ == "__main__":
    main()
