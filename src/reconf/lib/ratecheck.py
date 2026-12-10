"""Toc do THUC phia mang tu ban ghi sniffer (scripts/bridge_sniffer.py) + nguong kiem tra ROE.

Dong su kien (dau thoi gian = thoi diem KERNEL nhan goi, SO_TIMESTAMPNS; dong cuoi cung la epoch giay):
  S <dst> <dport> <sport> <ts>   SYN (1 ket noi moi)
  H <dst> <dport> <ts>           request HTTP ro
  D <dst> <ts>                   truy van DNS
Don vi/s = max(SYN, HTTP) + DNS (worker: Connection: close -> 1 request = 1 SYN; HTTPS chi thay SYN;
Nuclei giu ket noi -> dem dong H). SYN phat lai (cung dst/dport/sport) KHONG phai ket noi moi -> chi tinh lan dau.
Cua so: truot, (t-1, t]. Dong khong co dau thoi gian (dinh dang cu) bi bo qua.
"""
from collections import Counter

_MIN = {"S": 5, "H": 4, "D": 3}


def parse(lines):
    ev, seen = {"S": [], "H": [], "D": []}, {}
    for x in lines:
        f = x.split()
        if not f or f[0] not in ev or len(f) < _MIN[f[0]]:
            continue
        try:
            t = float(f[-1])
        except ValueError:
            continue
        if f[0] == "S":
            k = tuple(f[1:4])
            if k in seen:                   # SYN phat lai cua cung ket noi
                seen[k] = min(seen[k], t)
                continue
            seen[k] = t
            continue
        ev[f[0]].append(t)
    ev["S"] = list(seen.values())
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
