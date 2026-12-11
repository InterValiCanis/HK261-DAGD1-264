"""EV6 (TASK 18b): CUNG tap request o hai toc do (R = 40 va 5 req/s), 10 lan moi toc do, lab sach moi lan, XEN KE
toc do; dem su kien cua 3 cam bien theo nguon attacker; kiem dinh theo Phu luc EV6 (khoa).

    python scripts/ev6_run.py run [--n 10] [--slot 0]      # chay (tiep tuc duoc: bo qua lan da co ket qua)
    python scripts/ev6_run.py analyze                      # -> exports/ev/ev6.{json,md}

Tap request KHOA TRUOC (exports/ev/ev6_protocol.md): tien to B_max = 10 000 don vi cua thu tu chuan fixed_all tren
t01-s1, thu vien vong 1 (library_config e749e50f) - Gateway dung o lan tu choi dau tien (tien to, cung chuoi o moi
toc do). Thu tu lan chay: 40, 5, 40, 5, ... (xen ke).
Do moi lan (chi trong cua so tan cong [bat dau, ket thuc] cua chinh sach, nguon = IP attacker cua khe):
  suricata : so canh bao eve.json (event_type=alert, src_ip = attacker; khu trung 5-tuple+sid nhu telemetry)
  zeek     : so notice Scan::* trong notice.log (src = attacker) - misc/scan nguong mac dinh (Zeek 6.0.4)
  crs      : so thong diep ModSecurity (bo rule meta 949110/949111/980130/980140) trong audit JSON cua sidecar WAF
             (host shop) trong cua so tan cong (docker logs --since/--until)
Kiem dinh: Mann-Whitney U hai phia CHINH XAC (hoan vi, co hoa) 40 vs 5 moi cam bien; Holm tren 3 cam bien;
A12 = P(X40 > X5) + 0.5 P(=). Cam bien dat: p_Holm < 0.05 VA A12 >= 0.71. EV6 dat: >= 2/3 cam bien dat.
"""
import datetime as DT
import itertools
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from reconf.lib import storage as ST  # noqa: E402
from reconf import telemetry as TM  # noqa: E402

VARIANT = ("t01", 1)
B = 10000
RATES = (40, 5)
N_PER_RATE = 10
SENSORS = ("suricata", "zeek", "crs")
ALPHA, A12_MIN = 0.05, 0.71
LIB_SHA8 = "e749e50f"
EXP = os.path.join(ROOT, "exports", "ev", "ev6_runs")
OUT = os.path.join(ROOT, "exports", "ev", "ev6")


def schedule(n=N_PER_RATE):
    """[(lan, toc do)] xen ke 40, 5, 40, 5 ..."""
    return [(i, r) for i in range(1, n + 1) for r in RATES]


# ------------------------------------------------------------------ dem su kien (thuan, test offline)
def _iso_ts(s):
    s = s.replace("Z", "+00:00")
    if len(s) > 5 and s[-5] in "+-" and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]                    # suricata: +0000 -> +00:00
    return DT.datetime.fromisoformat(s).timestamp()


def count_suricata(lines, attacker, t0, t1):
    win = []
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if r.get("event_type") == "alert" and r.get("src_ip") == attacker and t0 <= _iso_ts(r["timestamp"]) <= t1:
            win.append(ln)
    return sum(TM.collect_ids_alerts(win).values())


def count_zeek(lines, attacker, t0, t1):
    n, fields = 0, None
    for ln in lines:
        if ln.startswith("#fields"):
            fields = ln.rstrip("\n").split("\t")[1:]
            continue
        if not ln.strip() or ln.startswith("#") or not fields:
            continue
        r = dict(zip(fields, ln.rstrip("\n").split("\t")))
        if not r.get("note", "").startswith("Scan::"):
            continue
        if attacker not in (r.get("src"), r.get("id.orig_h")):
            continue
        if t0 <= float(r["ts"]) <= t1:
            n += 1
    return n


def count_crs(lines):
    return sum(TM.collect_waf_alerts(lines).values())


# ------------------------------------------------------------------ thong ke (khong scipy)
def a12(x, y):
    gt = sum(1 for a in x for b in y if a > b)
    eq = sum(1 for a in x for b in y if a == b)
    return (gt + 0.5 * eq) / (len(x) * len(y))


def _u(x, y):
    """U cua x (dem hang trung binh khi hoa): sum_{a in x, b in y} [a > b] + 0.5 [a = b]."""
    return sum((a > b) + 0.5 * (a == b) for a in x for b in y)


def mann_whitney_exact(x, y):
    """p hai phia chinh xac theo hoan vi: P(|U - E[U]| >= |U_obs - E[U]|), duyet moi cach chia (C(20,10) = 184 756)."""
    pool, n = list(x) + list(y), len(x)
    mu = len(x) * len(y) / 2
    d_obs = abs(_u(x, y) - mu)
    hit = tot = 0
    idx = range(len(pool))
    for comb in itertools.combinations(idx, n):
        s = set(comb)
        xx = [pool[i] for i in comb]
        yy = [pool[i] for i in idx if i not in s]
        tot += 1
        hit += abs(_u(xx, yy) - mu) >= d_obs - 1e-12
    return hit / tot


def holm(ps):
    """{k: p} -> {k: p_holm} (dieu chinh buoc xuong, don dieu)."""
    order = sorted(ps, key=ps.get)
    m, run, out = len(ps), 0.0, {}
    for i, k in enumerate(order):
        run = max(run, min(1.0, (m - i) * ps[k]))
        out[k] = run
    return out


def analyze(rows):
    """rows: [{"rate", "counts": {sensor: n}}] -> ket qua theo Phu luc EV6."""
    res = {"sensors": {}, "n": {r: sum(1 for x in rows if x["rate"] == r) for r in RATES}}
    ps = {}
    for s in SENSORS:
        x = [r["counts"][s] for r in rows if r["rate"] == RATES[0]]
        y = [r["counts"][s] for r in rows if r["rate"] == RATES[1]]
        ps[s] = mann_whitney_exact(x, y)
        res["sensors"][s] = {"x40": x, "x5": y, "p": ps[s], "A12": round(a12(x, y), 4)}
    ph = holm(ps)
    for s in SENSORS:
        d = res["sensors"][s]
        d["p_holm"] = ph[s]
        d["pass"] = ph[s] < ALPHA and d["A12"] >= A12_MIN
    res["passed"] = sum(1 for s in SENSORS if res["sensors"][s]["pass"])
    res["EV6"] = res["passed"] >= 2
    return res


# ------------------------------------------------------------------ chay lab
def _waf_container(m):
    return next(sc["container"] for sc in m["sidecars"] if sc["kind"] == "waf")


def _docker_logs(name, t0, t1):
    since = DT.datetime.fromtimestamp(t0, DT.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    until = DT.datetime.fromtimestamp(t1 + 1, DT.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    r = subprocess.run(["docker", "logs", "--since", since, "--until", until, name], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    return (r.stdout + r.stderr).splitlines()


def run_one(i, rate, slot):
    import p4_run as P4
    import p7_run as P7
    from reconf.lib import library as L
    from reconf.lib.slot import Slot
    if not L.library_config_sha256().startswith(LIB_SHA8):
        raise SystemExit(f"DUNG: library_config {L.library_config_sha256()[:8]} != {LIB_SHA8} (thu vien vong 1)")
    P4.configure_slot(slot)
    tid, seed = VARIANT
    edir = os.path.join(EXP, f"r{rate:02d}_{i:02d}")
    os.makedirs(edir, exist_ok=True)

    def after(lab, m, ed, res):                              # lab con song: lay audit WAF trong cua so tan cong
        lines = _docker_logs(_waf_container(m), res["attack_start_wall"], res["attack_end_wall"])
        with open(os.path.join(ed, "waf_audit.log"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")
        res["crs_events"] = count_crs(lines)
    work = P7.policy_work("fixed_all", f"{tid}-s{seed}", B, {}, rate=rate, after=after)
    r = P4.one(tid, seed, mode="full", work=work, export_dir=edir)
    lb = r.get("library") or {}
    row = {"run": i, "rate": rate, "status": r.get("status"), "export_dir": os.path.relpath(edir, ROOT).replace(os.sep, "/"),
           "spent": lb.get("spent"), "n_invocations": lb.get("n_invocations"), "wall_s": lb.get("wall_s"),
           "attack_window": [lb.get("attack_start_wall"), lb.get("attack_end_wall")],
           "restarts": r.get("restarts"), "oom_killed": r.get("oom_killed"), "error": r.get("error")}
    if r.get("status") == "ok":
        att = Slot(slot).role_ip("attacker")
        b = os.path.join(ROOT, r["build_dir"])
        t0, t1 = row["attack_window"]
        eve = os.path.join(b, "suricata", "logs", "eve.json")
        notice = os.path.join(b, "zeek", "logs", "notice.log")
        row["counts"] = {"suricata": count_suricata(ST.read_lines(eve), att, t0, t1),
                         "zeek": count_zeek(ST.read_lines(notice), att, t0, t1) if _exists(notice) else 0,
                         "crs": lb.get("crs_events")}
        row["zeek_notice_log"] = _exists(notice)
    ST.write_json_atomic(os.path.join(edir, "ev6_row.json"), row)
    return row


def _exists(p):
    return os.path.exists(p) or os.path.exists(p + ".zst")


def load_rows():
    rows = []
    for i, r in schedule():
        p = os.path.join(EXP, f"r{r:02d}_{i:02d}", "ev6_row.json")
        if os.path.exists(p):
            rows.append(json.load(open(p, encoding="utf-8")))
    return rows


def render(res, rows):
    L_ = ["# EV6 — phòng thủ có trạng thái: cùng tập request ở 40 và 5 req/s (Phụ lục EV6, khoá)", "",
          f"Tập request: tiền tố B_max = {B} của fixed_all trên t01-s1 (thư viện {LIB_SHA8}); n = {res['n']}.", "",
          "| cảm biến | 40 req/s (10 lần) | 5 req/s (10 lần) | p (MWU chính xác) | p Holm | Â12 | đạt |",
          "|---|---|---|---|---|---|---|"]
    for s in SENSORS:
        d = res["sensors"][s]
        L_.append(f"| {s} | {d['x40']} | {d['x5']} | {d['p']:.4g} | {d['p_holm']:.4g} | {d['A12']} | "
                  f"{'ĐẠT' if d['pass'] else 'không'} |")
    L_ += ["", f"Cảm biến đạt: {res['passed']}/3 → **EV6 {'ĐẠT' if res['EV6'] else 'KHÔNG ĐẠT'}** (cần ≥ 2/3; "
           f"mỗi cảm biến: p_Holm < {ALPHA} và Â12 ≥ {A12_MIN}).", "",
           "Lần chạy: " + ", ".join(f"{x['rate']}/{x['run']}:{x['status']}" for x in rows)]
    return "\n".join(L_) + "\n"


def main(argv):
    if argv[1] == "run":
        n = int(argv[argv.index("--n") + 1]) if "--n" in argv else N_PER_RATE
        slot = int(argv[argv.index("--slot") + 1]) if "--slot" in argv else 0
        for i, rate in schedule(n):
            p = os.path.join(EXP, f"r{rate:02d}_{i:02d}", "ev6_row.json")
            if os.path.exists(p) and json.load(open(p, encoding="utf-8")).get("status") == "ok":
                continue
            t = time.time()
            row = run_one(i, rate, slot)
            print(json.dumps({k: row.get(k) for k in ("run", "rate", "status", "spent", "counts")},
                             default=str), f"{time.time() - t:.0f}s", flush=True)
            if row["status"] != "ok":                         # fail-fast: lan chay hong -> DUNG, khong lap mu
                print(row.get("error"), file=sys.stderr)
                return 1
        return 0
    rows = [r for r in load_rows() if r.get("status") == "ok"]
    res = analyze(rows)
    ST.write_json_atomic(OUT + ".json", {"result": res, "rows": rows})
    ST.write_text_atomic(OUT + ".md", render(res, rows))
    print(render(res, rows))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
