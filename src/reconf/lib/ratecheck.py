"""Toc do THUC phia mang tu ban ghi sniffer (scripts/bridge_sniffer.py) + nguong kiem tra ROE.

Dong su kien (dau thoi gian = thoi diem KERNEL nhan goi, SO_TIMESTAMPNS = dong ho THUC, epoch giay):
  S <dst> <dport> <sport> <ts> [<isn>]   SYN (1 ket noi moi); isn = so thu tu TCP (sniffer moi)
  H <dst> <dport> <ts>                   request HTTP ro
  D <dst> <ts>                           truy van DNS
  # clk <wall> <mono>                    mau dong ho cua sniffer moi 100 ms (time.time(), time.monotonic())
Don vi/s = max(SYN, HTTP) + DNS (worker: Connection: close -> 1 request = 1 SYN; HTTPS chi thay SYN;
Nuclei giu ket noi -> dem dong H). Cua so: truot, (t-1, t]. Dong khong co dau thoi gian (dinh dang cu) bi bo qua.

SYN phat lai: trung (dst, dport, sport, ISN) -> chi tinh lan dau. Log cu KHONG co ISN: trung (dst, dport, sport) trong
<= RETX_WINDOW_S giay moi la phat lai (cong nguon tam thoi DUNG LAI sau ~9 s la ket noi MOI).

HIEU CHINH BUOC NHAY DONG HO (may ao Docker Desktop/WSL2 lui dong ho thuc ~1.7 s moi ~28 s; dmesg "Time jumped
backwards"): offset(t) = wall - mono tu cac mau '# clk'. Moi su kien nam giua 2 mau lien tiep (theo thu tu ghi): chon
offset cua mau TRUOC hoac SAU sao cho mono = ts - offset roi vao [mono mau truoc, mono mau sau] (CACH 2; cach 1 = luon
lay mau truoc - sai co he thong voi goi giua buoc nhay va mau ke tiep). ts hieu chinh = mono + offset mau dau.
Buoc nhay |delta offset| >= CLOCK_STEP_MS giua 2 mau -> clock_steps(): run co buoc nhay HOP LE cho recall/tran nhung
KHONG HOP LE cho dau vet (Suricata/Zeek dung dong ho thuc) - ghi trong run_manifest + bao cao.
"""
from collections import Counter

_MIN = {"S": 5, "H": 4, "D": 3}
_TS = {"S": 4, "H": 3, "D": 2}          # vi tri dau thoi gian (S co the co ISN o cuoi)
RETX_WINDOW_S = 3.0
CLOCK_STEP_MS = 50.0
_EPS = 0.002


def clock_samples(lines):
    """[(chi so dong, wall, mono)] tu cac dong '# clk'."""
    out = []
    for i, x in enumerate(lines):
        if x.startswith("# clk "):
            f = x.split()
            try:
                out.append((i, float(f[2]), float(f[3])))
            except (IndexError, ValueError):
                continue
    return out


def clock_steps(lines, thr_ms=CLOCK_STEP_MS):
    """Buoc nhay dong ho thuc so voi monotonic giua 2 mau lien tiep: [{"wall", "mono", "step_ms"}]."""
    cs = clock_samples(lines)
    out = []
    for (_, w0, m0), (_, w1, m1) in zip(cs, cs[1:]):
        d = ((w1 - m1) - (w0 - m0)) * 1000.0
        if abs(d) >= thr_ms:
            out.append({"wall": round(w1, 6), "mono": round(m1, 6), "step_ms": round(d, 1)})
    return out


def corrected_times(lines):
    """{chi so dong su kien: ts hieu chinh} (CACH 2). Khong co mau '# clk' -> {} (dung ts kernel tho)."""
    cs = clock_samples(lines)
    if not cs:
        return {}
    off0 = cs[0][1] - cs[0][2]
    out, k = {}, 0
    for i, x in enumerate(lines):
        if not x or x[0] not in _TS or x.startswith("#"):
            continue
        while k < len(cs) and cs[k][0] < i:
            k += 1
        prev, nxt = (cs[k - 1] if k > 0 else None), (cs[k] if k < len(cs) else None)
        f = x.split()
        try:
            t = float(f[_TS[f[0]]])
        except (IndexError, ValueError, KeyError):
            continue
        lo = prev[2] if prev else float("-inf")
        hi = nxt[2] if nxt else float("inf")
        best = None
        for c in (prev, nxt):
            if c is None:
                continue
            m = t - (c[1] - c[2])
            dist = 0.0 if lo - _EPS <= m <= hi + _EPS else min(abs(m - lo), abs(m - hi))
            if best is None or dist < best[0]:
                best = (dist, m)
        out[i] = best[1] + off0
    return out


def parse(lines):
    """-> {"S": [ts], "H": [ts], "D": [ts]} (ts da hieu chinh buoc nhay dong ho neu co mau '# clk')."""
    corr = corrected_times(lines)
    ev, isn_seen, last = {"S": [], "H": [], "D": []}, set(), {}
    for i, x in enumerate(lines):
        f = x.split()
        if not f or f[0] not in ev or len(f) < _MIN[f[0]]:
            continue
        try:
            t = corr[i] if i in corr else float(f[_TS[f[0]]])
        except ValueError:
            continue
        if f[0] == "S":
            k = tuple(f[1:4])
            if len(f) > 5:                  # co ISN: phat lai = cung 4-tuple + cung ISN
                key = k + (f[5],)
                if key in isn_seen:
                    continue
                isn_seen.add(key)
            else:                           # log cu: phat lai chi khi trung trong <= RETX_WINDOW_S
                if k in last and t - last[k] <= RETX_WINDOW_S:
                    last[k] = t
                    continue
                last[k] = t
        ev[f[0]].append(t)
    return ev


def _win(ts):
    ts = sorted(ts)
    best, j = 0, 0
    for i, t in enumerate(ts):
        while ts[j] <= t - 1.0:
            j += 1
        best = max(best, i - j + 1)
    return best


def max_1s(lines):
    """So don vi lon nhat trong MOI cua so truot 1 s; None neu khong co su kien co dau thoi gian."""
    ev = parse(lines)
    if not any(ev.values()):
        return None
    return max(_win(ev["S"] + ev["D"]), _win(ev["H"] + ev["D"]))


def per_second(lines):
    """Bieu do so don vi theo tung giay (giay epoch nguyen): {"t0": giay dau, "units": [n0, n1, ...]}."""
    ev = parse(lines)
    if not any(ev.values()):
        return {"t0": None, "units": []}
    b = {k: Counter(int(t) for t in v) for k, v in ev.items()}
    secs = set().union(*[set(c) for c in b.values()])
    t0, t1 = min(secs), max(secs)
    return {"t0": t0, "units": [max(b["S"][s], b["H"][s]) + b["D"][s] for s in range(t0, t1 + 1)]}


# ---------------------------------------------------------------- khoang cach giua request (P8)
GAP_EDGES = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0)   # giay; nhom cuoi >= 10 s


def request_times(lines):
    """Dau thoi gian tung DON VI request (cung quy uoc don vi: luong SYN hoac HTTP lon hon, cong DNS), tang dan."""
    ev = parse(lines)
    base = ev["S"] if len(ev["S"]) >= len(ev["H"]) else ev["H"]
    return sorted(base + ev["D"])


def gap_hist(gaps):
    """Dem khoang cach theo nhom [0, e0), [e0, e1), ..., [e_last, +inf) -> list dai len(GAP_EDGES) + 1."""
    h = [0] * (len(GAP_EDGES) + 1)
    for g in gaps:
        i = 0
        while i < len(GAP_EDGES) and g >= GAP_EDGES[i]:
            i += 1
        h[i] += 1
    return h


def gap_stats(lines):
    """Mot action: so don vi, khoang thoi gian, toc do trung binh phia mang, khoang cach nho nhat, bieu do khoang cach."""
    ts = request_times(lines)
    if not ts:
        return {"n": 0, "span_s": 0.0, "mean_rate": None, "min_gap_s": None, "hist": gap_hist([])}
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    span = ts[-1] - ts[0]
    return {"n": len(ts), "span_s": round(span, 6), "mean_rate": round((len(ts) - 1) / span, 3) if span > 0 else None,
            "min_gap_s": round(min(gaps), 6) if gaps else None, "hist": gap_hist(gaps)}


def hist_quantile(hist, q):
    """Phan vi q tu bieu do nhom: tra CAN TREN cua nhom chua phan vi (None neu rong; inf neu nhom cuoi)."""
    n = sum(hist)
    if not n:
        return None
    need, acc = q * n, 0
    for i, c in enumerate(hist):
        acc += c
        if acc >= need:
            return GAP_EDGES[i] if i < len(GAP_EDGES) else float("inf")
    return float("inf")
