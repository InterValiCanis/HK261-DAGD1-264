"""TASK 26-6 (a): voi MOI fact GT v3 truot o vong 1 (exports/gt_v3/recompute.json), tim TIN HIEU trong du lieu tho
attacker da thu o vong 1 (D:/round1_src/<v>/build: zeek dns.log/http.log, log truy cap proxy; export/attacker_facts.json)
-> phan loai nguyen nhan. CHI doc log/GT de CHAN DOAN (khong vao thu vien).

    python scripts/gt_v3_signal_audit.py [--src D:/round1_src] -> exports/gt_v3/signal_audit.{md,json}

Nguon log: attacker = slot.roles.attacker (10.10.250.5). Zeek http.log chi thay HTTP thuong; HTTPS lay tu log proxy
(caddy/traefik/nginx JSON) - request toi app TLS truc tiep (khong qua proxy) khong co log -> 'no_log_https'.
"""
import argparse
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from reconf.lib import storage as ST  # noqa: E402
from v2.gt import routes as R  # noqa: E402

OUT = os.path.join(ROOT, "exports", "gt_v3", "signal_audit")
VARIANTS = ["t01-s1", "t01-s2", "t02-s2", "t03-s1", "t03-s2", "t04-s1", "t04-s2", "t02-s1"]


def zlines(p):
    if not os.path.exists(p):
        return []
    r = subprocess.run(["zstd", "-dc", p], capture_output=True)
    return r.stdout.decode("utf-8", "replace").splitlines()


def zeek(p):
    cols, out = None, []
    for ln in zlines(p):
        if ln.startswith("#fields"):
            cols = ln.split("\t")[1:]
        elif ln and not ln.startswith("#") and cols:
            out.append(dict(zip(cols, ln.split("\t"))))
    return out


def http_requests(build, atk):
    """[(host khong cong, port|None, path, status, server header|None)] cua attacker (zeek http + log proxy)."""
    out = []
    for r in zeek(os.path.join(build, "zeek", "logs", "http.log.zst")):
        if r.get("id.orig_h") == atk:
            st = r.get("status_code")
            out.append((r.get("host", "").split(":")[0].lower(), int(r["id.resp_p"]), r.get("uri", ""),
                        int(st) if st and st.isdigit() else None, None))
    for ln in zlines(os.path.join(build, "logs", "proxy", "access.log.zst")):
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        if "request" in d:                                     # caddy
            q = d["request"]
            if q.get("remote_ip") != atk:
                continue
            srv = ((d.get("resp_headers") or {}).get("Server") or [None])[0]
            h = q.get("host", "")
            out.append((h.split(":")[0].lower(), int(h.rsplit(":", 1)[1]) if ":" in h else (443 if q.get("tls") else 80),
                        q.get("uri", ""),
                        d.get("status"), srv))
        elif "ClientHost" in d:                                # traefik
            if d.get("ClientHost") != atk:
                continue
            rp = d.get("RequestPort")
            out.append(((d.get("RequestHost") or "").lower(),
                        int(rp) if str(rp).isdigit() else (443 if d.get("RequestScheme") == "https" else 80),
                        d.get("RequestPath", ""), d.get("DownstreamStatus"), None))
        elif "client" in d:                                    # nginx
            if d.get("client") != atk:
                continue
            out.append(((d.get("host") or "").split(":")[0].lower(), int(d["port"]) if str(d.get("port")).isdigit()
                        else None, d.get("uri", ""), d.get("status"), None))
    return out


def classify_endpoint(x, reqs_by_host, ip_of):
    u = urlsplit(x["value"])
    host = (u.hostname or "").lower()
    rx = R.pattern_regex(x["route"])
    hs = {host, ip_of.get(host, "")}
    port = u.port or (443 if u.scheme == "https" else 80)
    sts = [st for h in hs for (p, pth, st) in reqs_by_host.get(h, ()) if p in (port, None)
           and rx.match(R.normalize_route(pth))]
    if not sts:
        return ("no_request" if any(p in (port, None) for h in hs for (p, _, _) in reqs_by_host.get(h, ()))
                else "origin_not_reached"), []
    c = Counter(sts)
    if any(s and 200 <= s < 300 for s in c):
        return "got_2xx_not_recorded", sorted(c.items(), key=lambda kv: str(kv[0]))
    if c.get(429):
        return "rate_limited_429", sorted(c.items(), key=lambda kv: str(kv[0]))
    return "requested_non2xx", sorted(c.items(), key=lambda kv: str(kv[0]))


def audit(v, src, rec, gt):
    b = os.path.join(src, v, "build")
    m = json.load(open(os.path.join(b, "resolved_manifest.json"), encoding="utf-8"))
    atk = m["slot"]["roles"]["attacker"]
    reqs = http_requests(b, atk)
    by_host = defaultdict(list)
    servers = defaultdict(Counter)
    for h, port, pth, st, srv in reqs:
        by_host[h].append((port, pth, st))
        if srv:
            servers[srv.split("/")[0].lower()][st] += 1
    ip_of = {f["value"]: (f.get("attributes") or {}).get("a") for f in gt["facts"] if f["type"] == "domain_dns"}
    dnsq = Counter((r.get("query") or "").lower() for r in zeek(os.path.join(b, "zeek", "logs", "dns.log.zst"))
                   if r.get("id.orig_h") == atk)
    dns_ans = {(r.get("query") or "").lower(): r for r in zeek(os.path.join(b, "zeek", "logs", "dns.log.zst"))
               if r.get("id.orig_h") == atk and r.get("qtype_name") == "A"}
    rows = []
    for x in rec["miss_v3_round1"]:
        t, val = x["type"], x["value"]
        det = None
        if t == "endpoint":
            cause, det = classify_endpoint(x, by_host, ip_of)
        elif t == "domain_dns":
            a = dns_ans.get(val)
            if a is None:
                cause = "no_query"
            elif a.get("answers") in ("-", "", None) and a.get("rcode_name") == "NOERROR":
                cause = "answered_nodata_not_recorded"
            else:
                cause = "answered_not_recorded" if a.get("rcode_name") == "NOERROR" else f"rcode_{a.get('rcode_name')}"
            det = dnsq.get(val, 0)
        elif t == "ip":
            seen = any(val in (r.get("answers") or "") for r in dns_ans.values())
            touched = any(h == val for h in by_host)
            cause = "in_dns_answer" if seen else ("http_seen" if touched else "no_signal_ip")
        elif t == "service":
            ip = val.split(":")[0]
            cause = "host_ip_known" if any(ip in (r.get("answers") or "") for r in dns_ans.values()) else "no_signal_ip"
        elif t == "technology":
            c = servers.get(val)
            cause = (("server_header_on_non2xx" if not any(s and 200 <= s < 300 for s in c) else "server_header_2xx")
                     if c else "no_header_signal_in_logs")
            det = dict(c) if c else None
        else:                                                   # exposure
            ep = (gt_fact(gt, val) or {}).get("attributes", {}).get("endpoint")
            if ep and ep in {f["value"] for f in gt["facts"]} and not any(
                    y["value"] == ep for y in rec["miss_v3_round1"]):
                cause = "endpoint_found_rule_not_applied"
            elif ep:
                cause = "endpoint_missed"
            else:
                cause = "header_exposure_origin_missed"
        rows.append({"type": t, "value": val, "app": x.get("app"), "cause": cause, "detail": det})
    n429 = sum(1 for *_, st, _ in reqs if st == 429)
    return {"rows": rows, "attacker_requests_logged": len(reqs), "attacker_429": n429,
            "server_headers": {k: dict(v) for k, v in servers.items()}}


def gt_fact(gt, val):
    return next((f for f in gt["facts"] if f["value"] == val), None)


def render(res):
    L = ["# TASK 26-6 (a) — tín hiệu có trong dữ liệu thô vòng 1 mà không thành fact (GT v3)", "",
         "Nguồn: zeek dns.log/http.log + log proxy (caddy/traefik/nginx) của attacker 10.10.250.5 ở vòng 1 "
         "(D:/round1_src). HTTPS tới app không qua proxy: không có log.", "",
         "| biến thể | request attacker có log | 429 |", "|---|---|---|"]
    for v, x in res.items():
        L.append(f"| {v} | {x['attacker_requests_logged']} | {x['attacker_429']} |")
    c = Counter((r["type"], r["cause"]) for v, x in res.items() for r in x["rows"])
    L += ["", "## Loại × nguyên nhân × số mục (gộp 8 biến thể)", "", "| loại | nguyên nhân | số |", "|---|---|---|"]
    L += [f"| {t} | {cz} | {n} |" for (t, cz), n in sorted(c.items())]
    L += ["", "## Mục không phải endpoint", "", "| biến thể | loại | giá trị | nguyên nhân | chi tiết |", "|---|---|---|---|---|"]
    for v, x in res.items():
        for r in x["rows"]:
            if r["type"] != "endpoint":
                L.append(f"| {v} | {r['type']} | {r['value']} | {r['cause']} | {r['detail'] or ''} |")
    L += ["", "Chú giải: no_request = origin có request của attacker nhưng không hỏi đường dẫn này; origin_not_reached ="
          " không có request nào của attacker tới host đó trong log; got_2xx_not_recorded = attacker nhận 2xx nhưng "
          "không ghi fact (bộ phân loại Q1/soft-404 hoặc tầng GT khác); rate_limited_429 = chỉ nhận 429 (giới hạn tốc "
          "độ của proxy); requested_non2xx = nhận 3xx/4xx/5xx."]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="D:/round1_src")
    ap.add_argument("--v3", default=os.path.join(ROOT, "exports", "gt_v3", "may-nha"))
    a = ap.parse_args(argv)
    rec = json.load(open(os.path.join(ROOT, "exports", "gt_v3", "recompute.json"), encoding="utf-8"))
    res = {}
    for v in VARIANTS:
        gt = json.load(open(os.path.join(a.v3, v, "run1", "gt_v3_final.json"), encoding="utf-8"))
        res[v] = audit(v, a.src, rec[v], gt)
        print(v, Counter(r["cause"] for r in res[v]["rows"]).most_common(), "429:", res[v]["attacker_429"], flush=True)
    ST.write_json_atomic(OUT + ".json", res)
    ST.write_text_atomic(OUT + ".md", render(res))


if __name__ == "__main__":
    main()
