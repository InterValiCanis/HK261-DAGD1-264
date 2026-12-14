"""TASK 34b trên dữ liệu vòng 2 (OFFLINE, không chạy lab): trạng thái bằng chứng observed/inferred/conflicting/stale.

    python scripts/p34b_round2.py --src D:/round2_src --src429 D:/round2_429_src --proxy-root <dir results/*-round2> --proxy-root429 <dir results/*-round2-429>
        -> exports/p34b/round2_evidence.{md,json}

Luật: notes/rules_34b_34d.md (khai trước khi đếm), DÙNG CHUNG hàm evidence_states của scripts/p7_pilot_summary.py và bộ chấm
GT v3. Run vòng 2 = run trần (mode ceiling, thư viện đầy đủ, slot trong run_manifest). Nguồn mã phản hồi HTTP = access log
proxy của chính run: <src>/<v>/build/logs/proxy/access.log.zst, nếu không có thì tìm trong --proxy-root
(build/<v>@ceiling-*/logs/proxy/access.log.zst, trích từ nhánh results/*-round2-*; chọn bản có thời điểm gần finalized_at
nhất TRƯỚC thời điểm đó). Không có log proxy -> conflicting/stale = NA cho run đó (ghi rõ).
"""
import argparse
import glob
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
import p7_pilot_summary as PS  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

STATES = ("observed", "inferred", "conflicting", "stale")


def _tag_time(path):
    """build/<v>@ceiling-YYYYmmddTHHMMSS -> epoch (UTC giả định như tên thư mục)."""
    tag = os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(path)))).rsplit("-", 1)[-1]
    return datetime.strptime(tag, "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc).timestamp()


def find_proxy(run_dir, v, finalized, roots):
    p = os.path.join(run_dir, "build", "logs", "proxy", "access.log.zst")
    if os.path.exists(p):
        return p, "local"
    cands = []
    for r in roots:
        cands += glob.glob(os.path.join(r, "build", f"{v}@ceiling-*", "logs", "proxy", "access.log.zst"))
    if finalized is not None:
        cands = [c for c in cands if _tag_time(c) <= finalized]
    if not cands:
        return None, None
    return max(cands, key=_tag_time), "results_branch"


def proxy_map(path, att_ip):
    pmap = defaultdict(list)
    for ln in PS._zlines(path):
        if PS.RN._client_of(ln) != att_ip:
            continue
        q = json.loads(ln)
        rq = q.get("request") or {}
        host = q.get("RequestHost") or rq.get("host") or q.get("host")
        path_ = q.get("RequestPath") or rq.get("uri") or q.get("uri")
        if host and path_:
            h = str(host).rsplit(":", 1)[0] if str(host).count(":") == 1 else str(host)
            pmap[(h, str(path_).split("?", 1)[0])].append(PS.s_code(q))
    return pmap


def _finalized(man):
    f = man.get("finalized_at")
    if isinstance(f, (int, float)):
        return float(f)
    if isinstance(f, str):
        try:
            return datetime.fromisoformat(f.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def score(run_dir, v, gtc, roots):
    exp = os.path.join(run_dir, "export")
    man = PS._j(os.path.join(exp, "run_manifest.json"))
    slot = int(man.get("slot") or 0)
    PS.RN.configure(slot)
    um = PS._unslot(slot)
    g3, neu = gtc[v]
    facts = PS._j(os.path.join(exp, "attacker_facts.json"))
    prox, how = find_proxy(run_dir, v, _finalized(man), roots)
    pmap = proxy_map(prox, PS.RN.ATTACKER_IP) if prox else None
    st = PS.evidence_states(facts, um, g3, neu, pmap)
    return {"variant": v, "machine": open(os.path.join(run_dir, "machine.txt")).read().strip(),
            "commit": man.get("commit"), "library_config_sha256": man.get("library_config_sha256"),
            "proxy_log": None if not prox else {"source": how, "build": os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(prox))))},
            "states": st}


def render(res):
    L = ["# 34b trên dữ liệu vòng 2 — trạng thái bằng chứng (bổ sung sau pilot; luật notes/rules_34b_34d.md)", "",
         "OFFLINE, không chạy lab. Run trần vòng 2 (thư viện đầy đủ). Hàm evidence_states + bộ chấm GT v3 dùng chung với "
         "pilot (mục 13 của exports/p7/pilot_summary.md). conflicting theo GIÁ TRỊ: NA (log không giữ thuộc tính theo từng "
         "lần quan sát); conflicting/stale theo mã phản hồi HTTP (access log proxy). Không có log proxy -> NA.", ""]
    for name, rows in res.items():
        L += [f"## {name}", "", "| biến thể | máy | log proxy | " + " | ".join(f"{s} n (P)" for s in STATES) + " |",
              "|---|---|---|" + "---|" * len(STATES)]
        tot = {s: [0, 0, 0] for s in STATES}
        for r in rows:
            cells = []
            for s in STATES:
                x = r["states"][s]
                na = s in ("conflicting", "stale") and r["proxy_log"] is None
                cells.append("NA" if na else f"{x['n']} ({'NA' if x['precision'] is None else round(x['precision'], 3)})")
                if not na:
                    tot[s][0] += x["n"]
                    tot[s][1] += x["tp_facts"]
                    tot[s][2] += x["fp"]
            L.append(f"| {r['variant']} | {r['machine']} | {(r['proxy_log'] or {}).get('source', 'không có')} | "
                     + " | ".join(cells) + " |")
        L.append("| **tổng** | | | " + " | ".join(
            f"{n} ({round(tp / (tp + fp), 3) if tp + fp else 'NA'})" for n, tp, fp in tot.values()) + " |")
        L.append("")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="D:/round2_src")
    ap.add_argument("--src429", default="D:/round2_429_src")
    ap.add_argument("--proxy-root", action="append", default=[])
    ap.add_argument("--proxy-root429", action="append", default=[])
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p34b"))
    a = ap.parse_args(argv)
    gtc = {}
    for v in PS.VARIANTS:
        tid, seed = v.split("-s")
        m = PS.gen.resolve(tid, int(seed))
        gt3, _ = PS.D21.load_v3(a.v3, v)
        assert PS.gen.manifest_hash(m) == gt3["manifest_sha256"], v
        gtc[v] = PS.D21.scorer_gt(gt3, m)
    res = {}
    for name, root, proots in (("vòng 2 (log gốc)", a.src, a.proxy_root),
                               ("vòng 2 — chạy lại AIMD 429 (t03)", a.src429, a.proxy_root429)):
        rows = []
        for v in PS.VARIANTS:
            d = os.path.join(root, v)
            if os.path.isdir(os.path.join(d, "export")):
                rows.append(score(d, v, gtc, proots))
                print(name, v, {s: rows[-1]["states"][s]["n"] for s in STATES}, flush=True)
        res[name] = rows
    os.makedirs(a.out, exist_ok=True)
    ST.write_json_atomic(os.path.join(a.out, "round2_evidence.json"), res)
    with open(os.path.join(a.out, "round2_evidence.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write(render(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
