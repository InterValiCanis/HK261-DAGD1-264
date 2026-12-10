"""Worker QUAN SAT cho phan xu FP vong 0 (chay TRONG container prober o khe thanh phan, mang --internal; /w = scripts,
/src = src chi doc). Dung CHINH bo phan loai dung chung (reconf.classify) va labhttp.fetch (than toi BODY_CAP).

    python /w/fp_observe_worker.py plan.json out.json

plan: {"rate": R, "origins": {okey: {"scheme", "connect", "port", "host",
        "batches": [[path, ...], ...],   # fact endpoint attacker (dong, khong du doan soft404) theo buoc, thu tu chay
        "fp_paths": [...],               # FP dong con lai can phan xu (tap con cua batches)
        "gt_paths": [...]}}}             # sample_path muc GT endpoint chinh (origin khai bao)
Moi origin:
  1. van tay goc: BEHAVIOR_MIN duong dan ngau nhien (nx_suffixes) -> fingerprint (nhu oracle/attacker);
  2. MO PHONG attacker vong 1: moi lo (buoc) -> prefix_candidates(k = PREFIX_K, <= PREFIX_MAX, bo tien to da hieu
     chuan) -> PREFIX_PROBES duong dan ngau nhien -> prefix_fingerprint; nhan cua lo theo van tay sau buoc tien to
     (fact cu cung URL bi rut nhu library.prefix_step);
  3. quy tac ORACLE (k = 1, khong tran) tren muc GT exists -> tien to GT (U1); va tren GT + FP -> tien to phan xu;
  4. nhan tung FP / muc GT voi van tay goc, voi tien to phan xu, va nhan mo phong attacker.
Ra: chi ban tom tat (status, nhan, sha, chu ky) - khong luu than.
"""
import hashlib
import json
import sys
import time

sys.path[:0] = ["/w", "/src"]
from labhttp import fetch  # noqa: E402
from reconf import classify as Q  # noqa: E402

ORACLE_K = 1


class Fetcher:
    def __init__(self, o, rate):
        self.o, self.gap, self.cache, self.n, self.t = o, 1.0 / rate, {}, 0, 0.0

    def get(self, path, cache=True):
        if cache and path in self.cache:
            return self.cache[path]
        w = self.t + self.gap - time.monotonic()
        if w > 0:
            time.sleep(w)
        self.t = time.monotonic()
        for i in range(10):              # dung cu do (khong phai attacker): ton trong rate limit, cho roi hoi lai
            r = fetch(self.o["scheme"], self.o["connect"], self.o["port"], path, host_header=self.o["host"])
            self.n += 1
            if r.get("status") != 429:
                break
            self.retry429 = getattr(self, "retry429", 0) + 1
            time.sleep(1.0 + i)
            self.t = time.monotonic()
        if cache:
            self.cache[path] = r
        return r


def _tok(*parts):
    return Q.NX_TOKEN + hashlib.sha1("|".join(parts).encode()).hexdigest()[:10]


def probe_prefix(F, k, pre, salt):
    tok = _tok(k, pre, salt)
    samples = [(k + p, tok, F.get(p, cache=False)) for p in Q.prefix_probe_paths(pre, tok)]
    return Q.prefix_fingerprint(pre, samples), [{"path": s[0][len(k):], "status": s[2].get("status"),
                                                 "sig": Q.behavior_sig(s[2], s[0], s[1])} for s in samples]


def brief(r, url, fp):
    lab = Q.classify(r, url, fp)
    return {"status": r.get("status"), "length": r.get("length"), "sha": (r.get("body_sha256") or "")[:16],
            "location": r.get("location"), "label": lab.label, "detail": lab.detail, "sig": Q.behavior_sig(r, url)}


def origin_run(k, o, rate):
    F = Fetcher(o, rate)
    tok = _tok(k, "root")
    samples = [(f"{k}/{tok}{s}", tok, F.get(f"/{tok}{s}", cache=False)) for s in Q.nx_suffixes(tok[::-1])]
    root = Q.fingerprint(samples)
    out = {"root_fp": root, "root_probes": [{"status": s[2].get("status"), "sig": Q.behavior_sig(s[2], s[0], s[1])}
                                            for s in samples]}
    # ---- mo phong attacker (k = PREFIX_K, tran PREFIX_MAX / lo)
    done, apfp, att_label, att_log = set(), [], {}, []
    for bi, batch in enumerate(o["batches"]):
        resps = [(p, F.get(p)) for p in batch]
        obs = [(k + p, r, Q.classify(r, k + p, root + apfp).label) for p, r in resps if r.get("status") is not None]
        new = []
        for pre, _ in Q.prefix_candidates(obs, done=done):
            f, pr = probe_prefix(F, k, pre, f"att{bi}")
            done.add(pre)
            att_log.append({"batch": bi, "prefix": pre, "confirmed": bool(f), "probes": pr})
            if f:
                new.append(f)
        apfp += new
        for p, r in resps:
            lab = Q.classify(r, k + p, root + apfp).label
            if new and any(Q.matches_prefix(r, k + p, f) for f in new):
                lab = "soft404"
            att_label[p] = lab if p not in att_label or lab == "soft404" else att_label[p]
    out["attacker_prefixes"] = att_log
    # ---- quy tac oracle (k = 1): tren GT, va tren GT + FP (phan xu)
    gt = {p: F.get(p) for p in o["gt_paths"]}
    fps = {p: F.get(p) for p in o["fp_paths"]}

    def oracle_prefixes(items, salt, known):
        obs = [(k + p, r, Q.classify(r, k + p, root).label) for p, r in items.items()]
        res, log = [], []
        for pre, _ in Q.prefix_candidates(obs, k=ORACLE_K, limit=10 ** 6):
            if pre in known:
                f, pr = known[pre]
            else:
                f, pr = probe_prefix(F, k, pre, salt)
                known[pre] = (f, pr)
            log.append({"prefix": pre, "confirmed": bool(f), "sig": f["sig"] if f else None, "probes": pr})
            if f:
                res.append(f)
        return res, log
    known = {}
    gpfx, glog = oracle_prefixes(gt, "orc", known)
    upfx, ulog = oracle_prefixes({**gt, **fps}, "orc", known)
    out["gt_prefixes"], out["adj_prefixes"] = glog, ulog

    # chu ky phan hoi cho duong dan NGAU NHIEN o moi dang (ke ca dang co '/' cuoi, chua nam trong nx_suffixes): goc +
    # duoi moi tien to ung vien phan xu -> FP co chu ky trung = khong co bang chung ton tai (phan xu, khong doi Q1)
    nx = []
    forms = [("", "")] + [(x["prefix"].rstrip("/"), x["prefix"]) for x in ulog]
    for base, pre in forms:
        t = _tok(k, "form", pre)
        for form, pth in (("slash", f"{base}/{t}/"), ("multi_slash", f"{base}/{t}/{t[::-1]}/"),
                          ("plain", f"{base}/{t}"), ("html", f"{base}/{t}.html"), ("php", f"{base}/{t}.php")):
            r = F.get(pth, cache=False)
            sig = Q.behavior_sig(r, k + pth, t)
            if sig is not None and r.get("status") != 429:
                nx.append({"form": form, "prefix": pre or "/", "path": pth, "status": r.get("status"), "sig": sig})
    out["nx_sigs"] = nx

    def pmatch(r, url, fs):
        return next((f["prefix"] for f in fs if Q.matches_prefix(r, url, f)), None)
    out["gt"] = {p: dict(brief(r, k + p, root), u1_prefix=pmatch(r, k + p, gpfx)) for p, r in gt.items()}
    out["fp"] = {p: dict(brief(r, k + p, root), adj_prefix=pmatch(r, k + p, upfx), attacker_label=att_label.get(p))
                 for p, r in fps.items()}
    out["attacker_label"] = att_label
    out["requests"] = F.n
    out["retry429"] = getattr(F, "retry429", 0)
    return out


def main(plan_path, out_path):
    with open(plan_path, encoding="utf-8") as fh:
        plan = json.load(fh)
    res = {}
    for k, o in sorted(plan["origins"].items()):
        t0 = time.monotonic()
        res[k] = origin_run(k, o, plan.get("rate", 40))
        res[k]["seconds"] = round(time.monotonic() - t0, 1)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(res, fh)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
