"""TASK 41: chạy lại EV6 có nhật ký theo luật. Dự báo và tiêu chí: notes/spec_t41_ev6_rerun.md (khoá trước khi chạy).

    python scripts/t41_ev6.py predict                  # mô hình ngưỡng trên lần 5 req/s số 10 của EV6 gốc -> exports/ev/t41/predict.json
    python t41_ev6.py run --code <worktree 4736e20> --out <thư mục>   # trên azure; chạy tiếp được; dừng khi một lần hỏng
    python scripts/t41_ev6.py analyze --out <thư mục>  # -> exports/ev/t41/t41.{md,json}
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import statistics as S
import subprocess
import sys
import time
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CODE, LIB = "4736e20", "e749e50f"
THR = (2010937, 2010939, 2010935, 2010936, 2002910, 2001219)
N_IFACE = 3
BUSY = "pgrep -af '[r]un_queue.py|[p]7_run.py|[z]std ' ; docker ps -q"      # [x]: không tự khớp dòng lệnh của shell gọi nó
# dự báo khoá: số cảnh báo sau khử trùng 5-tuple+sid, mỗi lần chạy
PRED = {2010937: (5, 3), 2010939: (5, 3), 2010935: (3, 2), 2010936: (3, 2), 2002910: (3, 1), 2001219: (1, 1),
        1000002: (142, 142), 1000003: (24, 24), 2011802: (2, 2)}          # sid: (5 req/s, 40 req/s)


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def lines(p):
    if os.path.exists(p):
        return open(p, encoding="utf-8", errors="replace").read().splitlines()
    return subprocess.run(["zstd", "-dc"], input=open(p + ".zst", "rb").read(), capture_output=True, check=True).stdout.decode("utf-8", "replace").splitlines()


def by_sid(ev_lines, attacker, t0, t1, iso):
    """Số cảnh báo theo SID, khử trùng 5-tuple+sid trong cửa sổ tấn công (như telemetry.collect_ids_alerts)."""
    seen, c, sig = set(), Counter(), {}
    for ln in ev_lines:
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if e.get("event_type") != "alert" or e.get("src_ip") != attacker or not t0 <= iso(e["timestamp"]) <= t1:
            continue
        a = e["alert"]
        k = (e["src_ip"], e.get("src_port"), e.get("dest_ip"), e.get("dest_port"), e.get("proto"), a["signature_id"])
        if k not in seen:
            seen.add(k)
            c[a["signature_id"]] += 1
            sig[a["signature_id"]] = a["signature"]
    return c, sig


# ------------------------------------------------------------------ (a) dự báo
def predict():
    sys.path[:0] = [HERE, os.path.join(ROOT, "src")]
    import t36d_ev6_threshold as M
    ev = [json.loads(x) for x in lines(os.path.join(M.D, "r05_10_eve.json"))]
    w0, w1 = json.load(open(os.path.join(M.D, "r05_10_ev6_row.json")))["attack_window"]
    log = {r: [json.loads(x) for x in open(os.path.join(M.D, f"{r}_policy_log.jsonl"))] for r in ("r05_10", "r40_10")}
    d5, d40 = [M.dur(x) for x in log["r05_10"]], [M.dur(x) for x in log["r40_10"]]
    sc, b5, b40 = (w1 - w0) / sum(d5), [w0], [0.0]
    for x, y in zip(d5, d40):
        b5.append(b5[-1] + x * sc)
        b40.append(b40[-1] + y)

    def to40(t):
        i = next((i for i in range(len(d5)) if b5[i] <= t < b5[i + 1]), len(d5) - 1)
        return b40[i] + min(1, max(0, (t - b5[i]) / max(1e-9, b5[i + 1] - b5[i]))) * d40[i]
    obs, _ = by_sid([json.dumps(e) for e in ev if e.get("event_type") == "alert"], M.ATT, w0, w1, M.T)
    out = {}
    for sid, (typ, c, s, ports) in M.RULES.items():
        f = [(M.T(e["flow"]["start"]), e["flow_id"]) for e in ev if e.get("event_type") == "flow" and e.get("src_ip") == M.ATT
             and e.get("proto") == "TCP" and e["dest_port"] in ports and w0 <= M.T(e["flow"]["start"]) <= w1]
        out[str(sid)] = {"threshold": f"{typ}, count {c}, {s} s, by_src", "luong": len(f), "quan_sat_5": obs[sid],
                         "mo_hinh_5": M.sim([(t, i) for t, i in f for _ in range(N_IFACE)], typ, c, s),
                         "mo_hinh_40": M.sim([(to40(t), i) for t, i in f for _ in range(N_IFACE)], typ, c, s)}
    return {"gia_dinh": "mỗi luồng 1 SYN, thấy trên 3 giao diện, không truyền lại", "sid": out, "khong_threshold_5": {str(s): obs[s] for s in obs if s not in M.RULES}}


# ------------------------------------------------------------------ (b, c, e) chạy
def validity(row, man, rate):
    n = man.get("rate_net") or {}
    lim = {40: 41, 5: 6}[rate]
    drops = (man.get("sniffer") or {}).get("kernel_drops")
    return {"status_ok": row.get("status") == "ok", "no_restart": not any((row.get("restarts") or {}).values()), "no_oom": not row.get("oom_killed"),
            "same_requests": row.get("spent") in (6329, 6333) and row.get("n_invocations") == 65,
            "rate_ok": n.get("max_1s_sliding") is not None and n["max_1s_sliding"] <= lim, "no_drops": drops == 0, "no_clock_step": man.get("clock_steps") == []}


def run(code, out, n):
    code, out = os.path.abspath(code), os.path.abspath(out)
    h = subprocess.run(["git", "-C", code, "rev-parse", "--short=7", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", code, "status", "--porcelain", "-uno"], capture_output=True, text=True).stdout.strip()
    if h != CODE or dirty:
        raise SystemExit(f"DUNG: ma {h} (sach: {not dirty}) != {CODE}")
    os.chdir(code)
    sys.path[:0] = [os.path.join(code, "scripts"), os.path.join(code, "src"), os.path.join(code, "range", "gen")]
    import ev6_run as E
    for i, rate in E.schedule(n):
        name = f"r{rate:02d}_{i:02d}"
        dst = os.path.join(out, name)
        if os.path.exists(os.path.join(dst, "SHA256SUMS")):
            continue
        busy = subprocess.run(BUSY, shell=True, capture_output=True, text=True).stdout.split("\n")
        if any(x.strip() for x in busy):
            raise SystemExit(f"DUNG: may dang co viec khac: {busy[:3]}")
        t = time.time()
        row = E.run_one(i, rate, 0)
        man = json.load(open(os.path.join(code, row["export_dir"], "run_manifest.json"), encoding="utf-8")) if row.get("status") == "ok" else {}
        tmp = dst + ".tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.copytree(os.path.join(code, row["export_dir"]), os.path.join(tmp, "export"))
        b = os.path.join(code, "build", "t01-s1")
        if man.get("out"):
            b = man["out"]
        for sub in (("suricata", "logs"), ("zeek", "logs"), ("logs",)):
            if os.path.isdir(os.path.join(b, *sub)):
                shutil.copytree(os.path.join(b, *sub), os.path.join(tmp, "raw", *sub))
        v = validity(row, man, rate)
        json.dump({"row": row, "valid": all(v.values()), "valid_parts": v, "rules_sha256": sha(os.path.join(b, "suricata", "rules", "all.rules")),
                   "load1": os.getloadavg()[0], "code": h}, open(os.path.join(tmp, "t41_run.json"), "w", encoding="utf-8"), indent=1, default=str)
        fs = sorted(p for p in glob.glob(os.path.join(tmp, "**", "*"), recursive=True) if os.path.isfile(p))
        with open(os.path.join(tmp, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as fh:
            fh.writelines(f"{sha(p)}  {os.path.relpath(p, tmp)}\n" for p in fs)
        os.replace(tmp, dst)
        print(name, row.get("status"), row.get("counts"), "hop le" if all(v.values()) else [k for k, x in v.items() if not x], f"{time.time() - t:.0f}s", flush=True)
        if row.get("status") != "ok":
            return 1
    return 0


# ------------------------------------------------------------------ (d) phân tích
def judge(med):
    """med[sid][rate] = trung vị. Trả kết quả từng dự báo khoá (notes/spec_t41_ev6_rerun.md)."""
    m = lambda s, r: med.get(s, {}).get(r, 0)  # noqa: E731
    other = sorted(s for s in set(med) | set(PRED) if s not in THR)
    tot = sum(m(s, 5) - m(s, 40) for s in set(med) | set(PRED))
    return {"P1_sid_khong_threshold_bang_nhau": all(m(s, 5) == m(s, 40) for s in other),
            "P2_sid_threshold_trong_1": all(abs(m(s, r) - PRED[s][k]) <= 1 for s in THR for k, r in ((0, 5), (1, 40))),
            "P3_chieu_5_sid": all(m(s, 5) > m(s, 40) for s in THR if s != 2001219) and m(2001219, 5) == m(2001219, 40),
            "P4_chenh_tong_6_den_10": 6 <= tot <= 10, "chenh_tong": tot}


def analyze(out):
    sys.path[:0] = [HERE, os.path.join(ROOT, "src")]
    import ev6_run as E
    rows, per, bad, sig = [], {}, [], {}
    for d in sorted(glob.glob(os.path.join(out, "r[04]*_[01]*"))):
        x = json.load(open(os.path.join(d, "t41_run.json"), encoding="utf-8"))
        if not x["valid"]:
            bad.append((os.path.basename(d), [k for k, v in x["valid_parts"].items() if not v]))
            continue
        r = x["row"]
        c, sg = by_sid(lines(os.path.join(d, "raw", "suricata", "logs", "eve.json")), "10.10.250.5", *r["attack_window"], E._iso_ts)
        assert sum(c.values()) == r["counts"]["suricata"], d
        sig.update(sg)
        rows.append(r)
        per[os.path.basename(d)] = (r["rate"], c)
    res = E.analyze(rows)
    sids = sorted(set(PRED) | {s for _, c in per.values() for s in c})
    med = {s: {q: S.median([c[s] for k, c in per.values() if k == q]) for q in (5, 40)} for s in sids}
    j = judge(med)
    L = ["# TASK 41: chạy lại EV6 có nhật ký theo luật", "", f"Lần hợp lệ: {res['n']}. Không hợp lệ (giữ, loại khỏi phân tích): {bad or 'không có'}.", "",
         "## Tiêu chí EV6 gốc (không đổi)", "", "| Cảm biến | 40 req/s | 5 req/s | p | p Holm | Â12 | Đạt |", "|---|---|---|---:|---:|---:|---|"]
    for s in E.SENSORS:
        d = res["sensors"][s]
        L.append(f"| {s} | {d['x40']} | {d['x5']} | {d['p']:.3g} | {d['p_holm']:.3g} | {d['A12']} | {'đạt' if d['pass'] else 'không'} |")
    L += ["", f"Đạt {res['passed']}/3 → EV6 {'ĐẠT' if res['EV6'] else 'KHÔNG ĐẠT'}.", "", "## Số cảnh báo theo SID (trung vị [nhỏ nhất–lớn nhất]) so với dự báo", "",
          "| SID | Chữ ký | Có threshold | 5 req/s | Dự báo 5 | 40 req/s | Dự báo 40 |", "|---|---|---|---:|---:|---:|---:|"]
    for s in sids:
        cell = {}
        for q in (5, 40):
            z = [c[s] for k, c in per.values() if k == q]
            cell[q] = f"{med[s][q]:g} [{min(z)}–{max(z)}]"
        p = PRED.get(s, ("không dự báo", "không dự báo"))
        L.append(f"| {s} | {sig.get(s, '')} | {'có' if s in THR else 'không'} | {cell[5]} | {p[0]} | {cell[40]} | {p[1]} |")
    L += ["", "## Dự báo khoá", ""] + [f"- {k}: {('đúng' if v else 'SAI') if isinstance(v, bool) else v}" for k, v in j.items()] + [""]
    o = os.path.join(ROOT, "exports", "ev", "t41")
    os.makedirs(o, exist_ok=True)
    open(os.path.join(o, "t41.md"), "w", encoding="utf-8", newline="\n").write("\n".join(L))
    json.dump({"ev6": res, "du_bao": j, "khong_hop_le": bad, "theo_lan": {k: {"rate": q, "sid": {str(s): n for s, n in c.items()}} for k, (q, c) in per.items()}},
              open(os.path.join(o, "t41.json"), "w", encoding="utf-8", newline="\n"), ensure_ascii=False, indent=1)
    print("\n".join(L))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("predict", "run", "analyze"))
    ap.add_argument("--code")
    ap.add_argument("--out")
    ap.add_argument("--n", type=int, default=10)
    a = ap.parse_args()
    if a.cmd == "run":
        return run(a.code, a.out, a.n)
    if a.cmd == "analyze":
        return analyze(a.out)
    r = predict()
    os.makedirs(os.path.join(ROOT, "exports", "ev", "t41"), exist_ok=True)
    with open(os.path.join(ROOT, "exports", "ev", "t41", "predict.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(r, fh, ensure_ascii=False, indent=1)
    print(json.dumps(r, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
