"""33b-native: đầu ra Auto-Recon (result_*.json) -> fact cùng lược đồ với attacker_facts.json. OFFLINE, hàm thuần.

Luật khai TRƯỚC lượt native đầu tiên (notes/spec_33b_c_d.md, mục 33b-native). Dùng chung bộ chuẩn hoá với thư viện:
canon_*, norm_tech, nuclei_tech_names, nuclei_exposure_rules. KHÔNG đọc GT. Không kiểm lại với mục tiêu: công cụ báo gì
thì tính nấy (URL lịch sử đã chết vẫn là fact dự đoán, có thể thành FP).

    python scripts/ar_map.py <thư mục lượt> <miền gốc>      # -> attacker_facts.json, attacker_facts_nmap.json, policy_log.jsonl rỗng"""
import glob
import json
import os
import re
import sys
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.lib import library as L, resources as RS  # noqa: E402
from reconf.schema.canonical import canon_domain, canon_ip, canon_service, canon_url  # noqa: E402

PORT = re.compile(r"Port:(\d+)/(\w+) State:(\S+) Service:(\S*) Version:(.*)", re.S)
HTTP = {"http", "http-proxy", "http-alt"}


def service_proto(name):
    """Tên dịch vụ nmap -> giao thức của GT/thư viện: http | https | dns; tên khác giữ nguyên."""
    tls, _, base = name.rpartition("/")
    if tls in ("ssl", "tls") and base in HTTP or base == "https":
        return "https"
    return "http" if base in HTTP else "dns" if base == "domain" else base


def template_groups(allow=None):
    """template id -> (nhóm, tags) theo allowlist ghim hash."""
    return {i["id"]: (g, i.get("tags") or []) for g, x in (allow or RS.nuclei_allowlist())["groups"].items() for i in x["items"]}


def to_facts(result, root, groups):
    """-> (fact chính, fact chính + sản phẩm nmap)."""
    root, facts, extra = canon_domain(root), {}, {}

    def add(t, v, _into=None, **attrs):
        (facts if _into is None else _into).setdefault((t, v), attrs)

    def mine(h):
        return h == root or h.endswith("." + root)

    def url_fact(u):
        """URL -> (origin, path) sau khi ghi endpoint; None nếu không phải http(s) hoặc ngoài miền."""
        try:
            p = urlsplit(u if "://" in u else "http://" + u)
            port = p.port
        except ValueError:
            return None
        h = (p.hostname or "").lower()
        if p.scheme not in ("http", "https") or not mine(h):
            return None
        k = L.okey(p.scheme, h, port or {"http": 80, "https": 443}[p.scheme])
        pth = (p.path or "/") + ("?" + p.query if p.query else "")
        add("endpoint", canon_url(p.geturl()), origin=k, path=pth)
        return k, pth, canon_url(p.geturl())

    d = result.get(root) or {}
    for rec in (d.get("nsrecords") or []) + [x.split()[-1] for x in d.get("mxrecords") or []]:
        if mine(canon_domain(rec)):
            add("domain_dns", canon_domain(rec))
    for name, s in (d.get("subdomain") or {}).items():
        n = canon_domain(name)
        if not mine(n):
            continue
        add("domain_dns", n)
        ips = []
        for x in s.get("ips") or []:
            try:
                ips.append(canon_ip(x.split(":")[0]))         # "ip" hoặc "ip:<tên CDN>"
            except ValueError:
                continue
        for ip in ips:
            add("ip", ip)
        for pv in (s.get("portsandservice") or {}).values():
            m = PORT.match(pv)
            if not m or m[3] != "open" or not ips:             # nmap quét theo tên: lấy IP đầu công cụ ghi cho tên đó
                continue
            add("service", canon_service(ips[0], int(m[1]), service_proto(m[4]) or m[2]))
            prod = m[5].strip()
            if prod:
                t = L.norm_tech(re.split(r"\s+(?:httpd|\d)", prod, maxsplit=1)[0])
                if t:
                    add("technology", t, extra, origin=None, evidence="nmap")
        for url, w in (s.get("web") or {}).items():
            o = url_fact(url) if url else None
            if o:
                for t in w.get("technologydetails") or {}:
                    add("technology", L.norm_tech(t.split(":")[0]), origin=o[0])
            for lk in w.get("link") or []:
                url_fact(lk)
    for rows in (d.get("vulnerability") or {}).values():
        for x in rows:
            tid = x.get("templateid") or ""
            g, tags = groups.get(tid, (None, []))
            o = url_fact(x.get("matched") or "")
            if g is None or not o:
                continue
            fnd = {"template": tid, "matcher": x.get("matchername"), "tags": tags}
            if g == "tech":
                for t in L.nuclei_tech_names(fnd):
                    add("technology", t, origin=o[0], template=tid)
            else:
                for r in L.nuclei_exposure_rules(fnd):
                    add("exposure", f"{r}:{o[2]}", rule=r, origin=o[0], path=o[1], template=tid)
    lst = lambda f: [{"type": t, "value": v, "action": "autorecon", "attrs": a} for (t, v), a in sorted(f.items())]
    return lst(facts), lst({**extra, **facts})


def off_allowlist(result, root, groups):
    """Template xuất hiện trong kết quả mà KHÔNG thuộc allowlist (phải rỗng)."""
    d = result.get(canon_domain(root)) or {}
    return sorted({x.get("templateid") for rows in (d.get("vulnerability") or {}).values() for x in rows} - set(groups))


def main(d, root):
    rp = glob.glob(os.path.join(d, "result_*.json"))
    if not rp:
        raise SystemExit("không có result_*.json: lượt không có đầu ra, mọi chỉ số NA")
    res, groups = json.load(open(rp[0], encoding="utf-8")), template_groups()
    bad = off_allowlist(res, root, groups)
    if bad:
        raise SystemExit(f"DUNG: template ngoài allowlist: {bad}")
    main_f, with_nmap = to_facts(res, root, groups)
    for name, rows in (("attacker_facts.json", main_f), ("attacker_facts_nmap.json", with_nmap)):
        with open(os.path.join(d, name), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(rows, fh, ensure_ascii=False, indent=1)
    open(os.path.join(d, "policy_log.jsonl"), "a", encoding="utf-8").close()
    print(json.dumps({"facts": len(main_f), "with_nmap": len(with_nmap)}))


if __name__ == "__main__":
    main(*sys.argv[1:])
