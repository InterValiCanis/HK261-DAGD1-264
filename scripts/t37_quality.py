"""TASK 37a mục 2 — KPI Quality: tỉ lệ request TRÙNG và request SAI của từng lượt, từ log thô (OFFLINE, không chạy lab).

Định nghĩa do SV đặt 15/12/2026 09:40, TRƯỚC khi tính chỉ số này; các số khác của pilot đã xem. Nhãn: bổ sung sau pilot.
  Trùng  = trong MỘT lượt, lần thứ 2 trở đi của cùng khóa:
           HTTP (method, scheme, host, port, path, query đã sắp thứ tự tham số); DNS (qname, qtype); dò cổng (IP, cổng, giao thức).
  Sai    = request HTTP có (host, path) không thuộc GT của biến thể ở tầng nào: chính (GT v3), nới (A' relaxed), trung tính (mục trung
           tính v3 + quy tắc trung tính của bộ chấm: tệp tĩnh, tiền tố). Báo riêng hành động dò theo wordlist và phần còn lại.

Nguồn từng request (khớp đúng số đơn vị đã ghi ở policy_log, kiểm cho từng lượt):
  HTTP qua proxy = access log của proxy (kể cả HTTPS), client = attacker; HTTP trực tiếp = Zeek http.log tới IP không phải proxy;
  DNS = Zeek dns.log. Gán cho lần gọi: request thứ k của mỗi luồng thuộc lần gọi có số đếm tích luỹ (http_proxy, http_direct,
  dns_pkts) chứa k. Dò cổng: bộ cổng cố định của action (SYN = số cổng, kiểm từng lần gọi); ip_sweep: IP sống x SWEEP_PORTS (IP có fact mới + IP máy chủ DNS lab khi số SYN cho thấy nó được quét).
  tls_san (bắt tay TLS): loại riêng, khóa (IP, cổng, tls).
Nguồn thụ động (ct_log_query, passive_dns) không gửi gì tới mục tiêu: không tính.

    python scripts/t37_quality.py --out exports/kpi/quality_t37 --set <nhãn>=<thư mục exports/p7/runs>=<máy>:<tar.zst>[,<tar.zst>...] ...
"""
import argparse
import collections
import glob
import hashlib
import io
import json
import os
import re
import statistics
import sys
import tarfile
from urllib.parse import parse_qsl, urlencode, urlsplit

import zstandard

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import gt_v3_21d as D21  # noqa: E402
from reconf.lib import library as L, runner as RN, score as SC  # noqa: E402
from v2 import generate as gen  # noqa: E402
from v2.gt import routes as R  # noqa: E402

B_GRID = (1000, 2500, 5000, 10000)
# dns_brute_*: ở vùng có DNS wildcard, mỗi tên trong wordlist được xác minh bằng một GET HTTP -> cũng là dò theo wordlist
WORDLIST = frozenset(L.CD_LIST) | {"cd_tech_specific", "vhost_enum", "dns_brute_small", "dns_brute_large"}
SWEEP_PORTS = sorted(set(L.PORT_SETS["ports_web"]) | set(L.PORT_SETS["ports_web_alt"]))      # như thư viện 6f995179
NUCLEI = frozenset({"nuclei_tech", "nuclei_exposure_info"})
LOGS = {"logs/proxy/access.log.zst": "proxy", "zeek/logs/http.log.zst": "http", "zeek/logs/dns.log.zst": "dns"}
DEF_PORT = {"http": 80, "https": 443}


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def rows(p):
    with open(p, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def http_key(method, scheme, hostport, port, target):
    """-> (method, scheme, host, port, path, query chuẩn hoá thứ tự tham số)."""
    host, _, pt = str(hostport or "").lower().rpartition(":")
    if not host or not pt.isdigit():
        host, pt = str(hostport or "").lower(), None
    u = urlsplit(target if str(target).startswith("/") else "/" + str(target))
    q = urlencode(sorted(parse_qsl(u.query, keep_blank_values=True)))
    return method, scheme, host, int(pt or port or DEF_PORT.get(scheme, 0)), u.path or "/", q


def parse_proxy(raw, att):
    out = []
    for ln in raw.decode("utf-8", "replace").splitlines():
        if RN._client_of(ln) != att:
            continue
        d = json.loads(ln)
        if "RequestPath" in d:                                              # traefik
            out.append(http_key(d.get("RequestMethod"), d.get("RequestScheme"), d.get("RequestAddr") or d.get("RequestHost"),
                                None, d["RequestPath"]))
        elif "request" in d:                                                # caddy
            q = d["request"]
            out.append(http_key(q.get("method"), "https" if q.get("tls") else "http", q.get("host"), None, q.get("uri")))
        else:                                                               # nginx
            out.append(http_key(d.get("method"), d.get("scheme"), d.get("host"), d.get("port"), d.get("uri")))
    return out


def zeek_rows(raw):
    f, out = None, []
    for ln in raw.decode("utf-8", "replace").splitlines():
        if ln.startswith("#fields"):
            f = ln.split("\t")[1:]
        elif ln and ln[0] != "#":
            out.append(dict(zip(f, ln.split("\t"))))
    return out


def parse_direct(raw, att, proxy_ip):
    r = [x for x in zeek_rows(raw) if x["id.orig_h"] == att and x["id.resp_h"] != proxy_ip]
    r.sort(key=lambda x: float(x["ts"]))
    return [http_key(x["method"], "http", x["host"] if x["host"] != "-" else x["id.resp_h"], x["id.resp_p"], x["uri"]) for x in r]


def parse_dns(raw, att):
    r = [x for x in zeek_rows(raw) if x["id.orig_h"] == att]
    r.sort(key=lambda x: float(x["ts"]))
    return [(x["query"].lower().rstrip("."), x["qtype_name"]) for x in r]


# ---------------------------------------------------------------- GT: (host, path) thuộc tầng nào
class Gt:
    def __init__(self, v, gt3, m, relaxed):
        self.g, neu = D21.scorer_gt(gt3, m)
        self.rt = self.g["routing"]
        self.hosts = collections.defaultdict(lambda: collections.defaultdict(list))
        for f in self.g["facts"]:
            if f["type"] == "endpoint":
                self._add("main", f["attributes"])
        for f in neu:
            self._add("neutral", f["attributes"])
        for f in relaxed["facts"]:
            if f["type"] == "endpoint":
                self._add("relaxed", f["attributes"])
        self.cache = {}

    def _add(self, tier, a):
        host = urlsplit(a["origin"]).hostname
        self.hosts[host][tier].append(R.pattern_regex(a["route"]))

    def tier(self, k):
        c = (k[1], k[2], k[3], k[4], k[5])
        if c not in self.cache:
            self.cache[c] = self._tier(*c)
        return self.cache[c]

    def _tier(self, scheme, host, port, path, query):
        ok = f"{scheme}://{host}:{port}"
        al = R.alias_of(self.rt, ok)                          # IP / tên khác cùng backend -> origin khai báo (như bộ chấm)
        h = urlsplit(al).hostname if al else host
        pats = self.hosts.get(h)
        if pats is None:
            return None
        cand = {R.normalize_route(path + ("?" + query if query else "")), R.normalize_route(path)}
        for t in ("main", "relaxed", "neutral"):
            if any(rx.match(c) for rx in pats[t] for c in cand):
                return t
        info = {"attrs": {"origin": al or ok, "path": path, "url": ok + path}}
        return "neutral_rule" if SC.neutral_rule(self.g, "endpoint", info) else None


# ---------------------------------------------------------------- một lượt
def probes_of(row, dns_ip=None):
    """Khóa dò cổng / TLS của một lần gọi; None nếu không phải action dò cổng. Kèm cờ khớp số SYN đo."""
    a, t, syn = row["action"], row["target"], (row.get("measure") or {}).get("syn") or 0
    if a in L.PORT_SETS or a == "ports_top1000":
        ports = L.PORT_SETS.get(a) or TOP1000
        return [(t, p, "tcp") for p in ports], len(ports) == syn
    if a == "ip_sweep":
        ips = sorted(v for k, v in row.get("new_facts") or [] if k == "ip")
        if syn == (len(ips) + 1) * len(SWEEP_PORTS) and dns_ip not in ips:
            ips.append(dns_ip)                                # máy chủ DNS lab: sống, không mở cổng web -> có SYN, không có fact
        return [(ip, p, "tcp") for ip in ips for p in SWEEP_PORTS], len(ips) * len(SWEEP_PORTS) == syn
    if a == "tls_san":
        ip, _, p = t.rpartition(":")
        return [(ip, int(p), "tls")], syn == 1
    return None


TOP1000 = []


def analyse(log, http_p, http_d, dns, gt, cuts, dns_ip=None):
    """-> (kiểm khớp, {B hoặc 'full': chỉ số})."""
    ok = [x for x in log if x["decision"] == "ok"]
    cum, ev = collections.Counter(), []                       # ev: (chỉ số lần gọi, loại, khóa, action)
    streams = {"http_proxy": http_p, "http_direct": http_d, "dns_pkts": dns}
    syn_ok = True
    for n, x in enumerate(ok):
        a = x["action"]
        if a in L.PASSIVE:
            continue
        for f, s in streams.items():
            c = (x.get("measure") or {}).get(f) or 0
            for k in s[cum[f]:cum[f] + c]:
                ev.append((n, "dns" if f == "dns_pkts" else "http", k, a))
            cum[f] += c
        pr = probes_of(x, dns_ip)
        if pr:
            syn_ok &= pr[1]
            ev += [(n, "tls" if k[2] == "tls" else "port", k, a) for k in pr[0]]
    chk = {f: [len(s), cum[f]] for f, s in streams.items()}
    chk["exact"] = all(a == b for a, b in chk.values()) and syn_ok
    chk["syn_ok"], chk["env_retry_units"] = syn_ok, sum(int(x.get("env_retry_cost") or 0) for x in log)
    out = {}
    for B, k in cuts.items():
        seen, n, dup = set(), collections.Counter(), collections.Counter()
        grp, bad, tiers = collections.Counter(), collections.Counter(), collections.Counter()
        dact, bact = collections.Counter(), collections.Counter()
        for i, typ, key, a in ev:
            if i >= k:
                break
            n[typ] += 1
            if (typ, key) in seen:
                dup[typ] += 1
                dact[a] += 1
            seen.add((typ, key))
            if typ == "http":
                g = "wordlist" if a in WORDLIST else "nuclei" if a in NUCLEI else "other"
                t = gt.tier(key)
                grp[g] += 1
                tiers[t or "none"] += 1
                bad[g] += t is None
                bact[a] += t is None
        out[B] = {"n": dict(n), "dup": dict(dup), "http_by_group": dict(grp), "invalid": dict(bad), "tiers": dict(tiers),
                  "dup_by_action": dict(dact), "invalid_by_action": dict(bact)}
    return chk, out


def parse_set(s):
    label, root, rest = s.split("=", 2)
    mach, arcs = rest.split(":", 1)
    return label, root, mach, arcs.split(",")


def load_runs(root):
    need = {}
    for f in sorted(glob.glob(os.path.join(root, "*", "*", "policy_log.jsonl"))):
        d = os.path.dirname(f)
        if not os.path.exists(os.path.join(d, "run.json")):
            continue                                          # lượt đang chạy dở lúc chụp
        run = json.load(open(os.path.join(d, "run.json"), encoding="utf-8"))
        need[os.path.basename(str(run["build_dir"]).replace("\\", "/"))] = (d, run)
    return need


def archive_logs(arcs, need):
    """Đọc tuần tự các gói tar.zst -> yield (build, {proxy,http,dns: bytes})."""
    cur, buf = None, {}
    for arc in arcs:
        with open(arc, "rb") as fh:
            t = tarfile.open(fileobj=zstandard.ZstdDecompressor().stream_reader(fh), mode="r|")
            for m in t:
                mo = re.match(r"(?:.*/)?(t\d\d-s\d+@[^/]+)/(.+)$", m.name)
                if not mo or mo.group(1) not in need:
                    continue
                if mo.group(1) != cur:
                    if buf:
                        yield cur, buf
                    cur, buf = mo.group(1), {}
                if mo.group(2) in LOGS:
                    buf[LOGS[mo.group(2)]] = zstandard.ZstdDecompressor().stream_reader(t.extractfile(m)).read()
        if buf:
            yield cur, buf
        cur, buf = None, {}


def experiment(label, name):
    if label == "pilot":
        return "pilot"
    if re.search(r"_B1000_k\d+$", name):
        return "32c-B1000"
    if re.search(r"_r[12]$", name):
        return "32d"
    return None                                               # supp32m (r3) và lượt khác: không thuộc mục này


def rate(a, b):
    return a / b if b else None


def metrics(c):
    n, d, g, b = c["n"], c["dup"], c["http_by_group"], c["invalid"]
    tot = sum(n.values())
    rest_n, rest_b = g.get("other", 0) + g.get("nuclei", 0), b.get("other", 0) + b.get("nuclei", 0)
    nh = n.get("http", 0)
    return {"dup_http": rate(d.get("http", 0), nh), "dup_dns": rate(d.get("dns", 0), n.get("dns", 0)),
            "dup_port": rate(d.get("port", 0), n.get("port", 0)), "dup_tls": rate(d.get("tls", 0), n.get("tls", 0)),
            "dup_all": rate(sum(d.values()), tot), "invalid_http": rate(sum(b.values()), nh),
            "invalid_wordlist": rate(b.get("wordlist", 0), g.get("wordlist", 0)), "invalid_rest": rate(rest_b, rest_n),
            "invalid_rest_no_nuclei": rate(b.get("other", 0), g.get("other", 0)),
            "invalid_http_static_as_bad": rate(sum(b.values()) + c["tiers"].get("neutral_rule", 0), nh), "requests": tot}


def q3(v):
    v = sorted(x for x in v if x is not None)
    if not v:
        return None
    q = statistics.quantiles(v, n=4, method="inclusive") if len(v) > 1 else [v[0]] * 3
    return [round(statistics.median(v), 4), round(q[0], 4), round(q[2], 4), len(v)]


COLS = (("dup_http", "Trùng HTTP"), ("dup_dns", "Trùng DNS"), ("dup_port", "Trùng dò cổng"), ("dup_all", "Trùng gộp"),
        ("invalid_http", "Sai HTTP"), ("invalid_wordlist", "Sai (wordlist)"), ("invalid_rest", "Sai (còn lại)"),
        ("invalid_rest_no_nuclei", "Sai (còn lại, trừ Nuclei)"))


def fmt(x):
    return "—" if x is None else f"{100 * x[0]:.1f} [{100 * x[1]:.1f}; {100 * x[2]:.1f}]"


def render(res):
    md = ["# KPI Quality: tỉ lệ request trùng và request sai (TASK 37a mục 2)", "",
          "**Bổ sung sau pilot.** Định nghĩa do SV đặt 15/12/2026 09:40, trước khi tính chỉ số này; các số khác của pilot đã xem.",
          "Trung vị [tứ phân vị 1; 3] theo lượt, đơn vị %. Dấu — : phương pháp không gửi loại request đó trong ngân sách này; "
          "lượt không gửi loại đó không vào trung vị (số lượt có dữ liệu: phần tử thứ 4 trong JSON).", "",
          f"Số lượt: {res['n_runs']}; khớp tuyệt đối số request giữa log thô và policy_log: {res['n_exact']}/{res['n_runs']}.", ""]
    if res["missing"]:
        md += ["Lượt không có log thô: " + ", ".join(res["missing"]), ""]
    if res["inexact"]:
        md += ["Lượt lệch số đếm (log thô nhiều hơn policy_log 7–15 request trực tiếp, hoặc SYN của ip_sweep không tách được IP; chi tiết ở JSON): "
               + ", ".join(res["inexact"]), ""]
    for e in ("pilot", "32c-B1000", "32d"):
        md += [f"## {e}", "", "| Phương pháp | B | lượt | " + " | ".join(c for _, c in COLS) + " |", "|---|---:|---:|" + "---:|" * len(COLS)]
        for x in res["table"]:
            if x["exp"] == e:
                md.append(f"| {x['policy']} | {x['B']} | {x['n']} | " + " | ".join(fmt(x[c]) for c, _ in COLS) + " |")
        md.append("")
    md += ["## Cách đếm", "", "```", __doc__.split("    python scripts")[0].strip(), "```", "",
           "## Đầu vào", "", "| Tệp | sha256 |", "|---|---|"] + [f"| {k} | {v} |" for k, v in res["inputs"].items()] + [""]
    return "\n".join(md)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", action="append", required=True)
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "kpi", "quality_t37"))
    a = ap.parse_args(argv)
    from reconf.lib import resources as RS
    TOP1000[:] = [int(x) for x in RS.load_wordlist("ports_top1000")]
    gts, mans, runs, inputs, missing = {}, {}, [], {}, []
    for s in a.set:
        label, root, mach, arcs = parse_set(s)
        need = {b: (d, r) for b, (d, r) in load_runs(root).items() if experiment(label, os.path.basename(d))}
        for arc in arcs:
            inputs[os.path.basename(arc)] = sha_file(arc)
        h = hashlib.sha256()
        for b in sorted(need):
            h.update(open(os.path.join(need[b][0], "policy_log.jsonl"), "rb").read())
        inputs[f"{label}/{mach}: {len(need)} policy_log.jsonl (băm nối theo thứ tự thư mục build)"] = h.hexdigest()
        got = set()
        for b, logs in archive_logs(arcs, need):
            if b in got or len(logs) < 3:
                continue
            d, run = need[b]
            v, name = os.path.basename(os.path.dirname(d)), os.path.basename(d)
            if v not in gts:
                tid, seed = v.split("-s")
                mans[v] = gen.resolve(tid, int(seed))
                g3, _ = D21.load_v3(a.v3, v)
                gts[v] = Gt(v, g3, mans[v], json.load(open(os.path.join(d, "gt_relaxed.json"), encoding="utf-8")))
            slot = int(run.get("slot") or 0)
            RN.configure(slot)
            assert slot == 0, (d, slot)                        # mọi lượt pilot/32c/32d chạy ở khe 0
            px = mans[v]["proxy"]["ip"]
            log = rows(os.path.join(d, "policy_log.jsonl"))
            pr = json.load(open(os.path.join(d, "policy_result.json"), encoding="utf-8"))
            if pr.get("behavior") == "prefix" and pr.get("cuts"):
                cuts = {int(B): c["k"] for B, c in pr["cuts"].items()}
            else:
                cuts = {int(pr["B"]): 10 ** 9}
            chk, cells = analyse(log, parse_proxy(logs["proxy"], RN.ATTACKER_IP), parse_direct(logs["http"], RN.ATTACKER_IP, px),
                                 parse_dns(logs["dns"], RN.ATTACKER_IP), gts[v], cuts, mans[v]["dns"]["ip"])
            runs.append({"exp": experiment(label, name), "machine": mach, "variant": v, "run": name, "policy": pr["policy"],
                         "check": chk, "cells": cells})
            got.add(b)
            print(mach, v, name, "khop" if chk["exact"] else chk, flush=True)
        missing += [f"{mach}:{need[b][0].split('runs')[-1]}" for b in sorted(set(need) - got)]
    tab = collections.defaultdict(list)
    for r in runs:
        for B, c in r["cells"].items():
            tab[(r["exp"], r["policy"], B)].append(metrics(c))
    table = [{"exp": e, "policy": p, "B": B, "n": len(x), **{k: q3([m[k] for m in x]) for k in x[0]}}
             for (e, p, B), x in sorted(tab.items())]
    res = {"label": "bo sung sau pilot; dinh nghia 15/12/2026 09:40", "n_runs": len(runs),
           "n_exact": sum(r["check"]["exact"] for r in runs), "missing": missing,
           "inexact": [f"{r['machine']}:{r['variant']}/{r['run']}" for r in runs if not r["check"]["exact"]],
           "inputs": inputs, "table": table, "runs": runs}
    for ext, txt in (("json", json.dumps(res, ensure_ascii=False, sort_keys=True, separators=(",", ":"))), ("md", render(res))):
        with open(a.out + "." + ext + ".tmp", "w", encoding="utf-8", newline="\n") as fh:
            fh.write(txt)
        os.replace(a.out + "." + ext + ".tmp", a.out + "." + ext)
    print("xong", res["n_exact"], "/", res["n_runs"], "thieu", len(missing))


if __name__ == "__main__":
    main()
