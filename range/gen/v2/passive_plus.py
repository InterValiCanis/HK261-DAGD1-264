"""TASK 34a (bổ sung sau pilot, SV duyệt 14/12 09:11 + bổ sung 09:38): dữ liệu và logic truy vấn của 3 nguồn thụ động giả
lập cho bản "v2+passive" — crt.sh giả, Wayback CDX giả, RDAP (RFC 9083). Không dùng trong số liệu GĐ1.

Nguồn sinh (KHÔNG đọc GT; hàm thuần, chỉ nhận manifest + dữ liệu thụ động đã có trong lab):
- crt.sh: CÙNG log chứng chỉ giả lập mà ct_log_query đọc (mục do make_certs sinh từ cert thật của lab).
- Wayback CDX: URL công khai `/`, `/robots.txt`, `/sitemap.xml` của các tên ĐÃ công khai qua nguồn thụ động sẵn có
  (apex + SAN trong log CT + bản ghi pDNS current/historic). Không thêm tên mới, không dùng endpoint/đường dẫn GT.
  Scheme/cổng lấy từ manifest.endpoints nếu tên có ở đó, không thì http:80 (tên cũ đã chết).
- RDAP: bản ghi đăng ký giả lập cho domain trong ROE và mạng target_cidr (ngày cố định, tất định).
"""
import ipaddress
from urllib.parse import parse_qs

CRTSH_FIELDS = ("issuer_ca_id", "issuer_name", "common_name", "name_value", "id", "entry_timestamp", "not_before",
                "not_after", "serial_number")
CDX_FIELDS = ("urlkey", "timestamp", "original", "mimetype", "statuscode", "digest", "length")
ARCHIVE_PATHS = ("/", "/robots.txt", "/sitemap.xml")
ARCHIVE_TS = "20250115100000"           # = ngày seed cố định của lab (WP_SEED_POST_DATE), tất định
LAB_CA_ID = 1
RDAP_EVENTS = [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
               {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
               {"eventAction": "last update of RDAP database", "eventDate": "2025-01-15T10:00:00Z"}]


def _crt_time(s, frac=False):
    t = str(s).replace("+00:00", "").replace("Z", "")
    return t + (".000" if frac and "." not in t else "")


# ---------------------------------------------------------------- crt.sh
def crtsh_rows(ct_entries):
    """Mục log CT của lab (write_ct) -> hàng JSON đúng trường crt.sh."""
    rows = []
    for e in ct_entries:
        rows.append({"issuer_ca_id": LAB_CA_ID, "issuer_name": e["issuer_name"], "common_name": e["common_name"],
                     "name_value": e["name_value"], "id": int(e["id"]),
                     "entry_timestamp": _crt_time(e["entry_timestamp"], frac=True),
                     "not_before": _crt_time(e["not_before"]), "not_after": _crt_time(e["not_after"]),
                     "serial_number": e["serial_number"]})
    return rows


def _name_match(pattern, name):
    """crt.sh q: '%.d' = mọi tên con của d; '%d' = hậu tố; không có % = khớp đúng (không phân biệt hoa thường)."""
    p, n = pattern.strip().lower(), name.strip().lower().rstrip(".")
    if p.startswith("%."):
        return n.endswith(p[1:])
    if p.startswith("%"):
        return n.endswith(p[1:])
    return n == p


def crtsh_query(rows, q):
    return [r for r in rows if any(_name_match(q, n) for n in [r["common_name"], *r["name_value"].split("\n")])]


# ---------------------------------------------------------------- Wayback CDX
def public_names(m, ct_entries, pdns):
    names = {m["domain"].lower()}
    for e in ct_entries:
        names |= {n.lower() for n in e["name_value"].split("\n") if n}
    for r in (pdns or {}).get("records", []):
        names.add(r["name"].lower())
    dom = m["domain"].lower()
    return sorted(n for n in names if n == dom or n.endswith("." + dom))


def _origin(m, name):
    eps = [e for e in m.get("endpoints", []) if e["fqdn"].lower() == name]
    if not eps:
        return "http", 80
    e = min(eps, key=lambda e: (e["scheme"] != "https", e["port"]))
    return e["scheme"], e["port"]


def surt(url):
    """urlkey kiểu CDX (SURT): đảo nhãn host, bỏ www/scheme, cổng mặc định."""
    scheme, rest = url.split("://", 1)
    host, _, path = rest.partition("/")
    h, _, port = host.partition(":")
    labels = [x for x in h.lower().split(".") if x]
    if labels and labels[0] == "www":
        labels = labels[1:]
    key = ",".join(reversed(labels))
    if port and port not in ("80", "443"):
        key += ":" + port
    return key + ")/" + path.lower()


def archive_records(m, ct_entries, pdns):
    out = []
    for n in public_names(m, ct_entries, pdns):
        sch, port = _origin(m, n)
        base = f"{sch}://{n}" + ("" if (sch, port) in (("http", 80), ("https", 443)) else f":{port}")
        for p in ARCHIVE_PATHS:
            url = base + p
            mime = "text/html" if p == "/" else ("text/plain" if p.endswith(".txt") else "text/xml")
            out.append({"urlkey": surt(url), "timestamp": ARCHIVE_TS, "original": url, "mimetype": mime,
                        "statuscode": "200", "digest": "-", "length": "-"})
    return sorted(out, key=lambda r: r["urlkey"])


def _url_match(pattern, match_type, rec):
    """url=*.d/* | d/* | d (matchType exact|prefix|host|domain) theo CDX server."""
    p = pattern.strip().lower()
    for pre in ("http://", "https://"):
        if p.startswith(pre):
            p = p[len(pre):]
    orig = rec["original"].lower().split("://", 1)[1]
    host = orig.split("/", 1)[0].split(":", 1)[0]
    path = "/" + orig.split("/", 1)[1] if "/" in orig else "/"
    wild_host = p.startswith("*.")
    if wild_host:
        p, match_type = p[2:], "domain"
    phost, _, ppath = p.partition("/")
    phost = phost.split(":", 1)[0]
    prefix = ppath.endswith("*")
    ppath = "/" + ppath.rstrip("*")
    if match_type == "domain":
        host_ok = host == phost or host.endswith("." + phost)
        return host_ok and (path.startswith(ppath) if prefix or ppath != "/" else True)
    if match_type == "host" or prefix:
        return host == phost and path.startswith(ppath)
    if match_type == "prefix":
        return host == phost and path.startswith(ppath)
    return host == phost and path == ppath


def cdx_query(records, query_string):
    """-> (content_type, body). output=json: mảng mảng có hàng tiêu đề; mặc định text: dòng cách nhau bởi dấu cách.
    fl=<trường,...> chọn cột (mặc định đủ 7 cột CDX); collapse=urlkey khử trùng theo urlkey; limit."""
    qs = parse_qs(query_string, keep_blank_values=True)
    url = (qs.get("url") or [""])[0]
    mt = (qs.get("matchType") or ["exact"])[0]
    fl = [f for f in ((qs.get("fl") or [""])[0].split(",")) if f] or list(CDX_FIELDS)
    fl = [f for f in fl if f in CDX_FIELDS] or list(CDX_FIELDS)
    rows = [r for r in records if url and _url_match(url, mt, r)]
    if "urlkey" in [c.split(":")[0] for c in qs.get("collapse", [])]:
        seen, uniq = set(), []
        for r in rows:
            if r["urlkey"] not in seen:
                seen.add(r["urlkey"])
                uniq.append(r)
        rows = uniq
    if qs.get("limit"):
        rows = rows[:max(0, int(qs["limit"][0]))]
    table = [[r[f] for f in fl] for r in rows]
    if (qs.get("output") or ["text"])[0] == "json":
        import json
        return "application/json", json.dumps(([fl] + table) if table else [])
    return "text/plain", "".join(" ".join(t) + "\n" for t in table)


# ---------------------------------------------------------------- RDAP (RFC 9083)
def _entity():
    return {"objectClassName": "entity", "handle": "RANGE-LAB", "roles": ["registrant"],
            "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Range Lab (giả lập)"],
                                     ["kind", {}, "text", "org"]]]}


def rdap_domain(m, name):
    dom = m["domain"].lower()
    n = name.lower().rstrip(".")
    if n != dom:
        return None
    return {"rdapConformance": ["rdap_level_0"], "objectClassName": "domain", "handle": "RANGE-" + dom.upper(),
            "ldhName": dom, "status": ["active"], "events": RDAP_EVENTS, "entities": [_entity()],
            "nameservers": [{"objectClassName": "nameserver", "ldhName": "ns." + dom}],
            "notices": [{"title": "Range lab", "description": ["Bản ghi giả lập trong lab cô lập, sinh từ manifest."]}]}


def rdap_ip(m, addr):
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return None
    net = ipaddress.ip_network(m["network"]["target_cidr"])
    if a not in net:
        return None
    return {"rdapConformance": ["rdap_level_0", "cidr0"], "objectClassName": "ip network",
            "handle": "RANGE-LAB-NET", "name": "RANGE-LAB-NET", "ipVersion": "v4",
            "startAddress": str(net.network_address), "endAddress": str(net.broadcast_address),
            "cidr0_cidrs": [{"v4prefix": str(net.network_address), "length": net.prefixlen}],
            "status": ["active"], "events": RDAP_EVENTS, "entities": [_entity()]}


def dataset(m, ct_entries, pdns):
    """Toàn bộ dữ liệu phục vụ (ghi ra build/<v>/passive_plus/data.json; server chỉ đọc tệp này)."""
    return {"domain": m["domain"], "target_cidr": m["network"]["target_cidr"], "crtsh": crtsh_rows(ct_entries),
            "cdx": archive_records(m, ct_entries, pdns), "rdap_domain": rdap_domain(m, m["domain"]),
            "rdap_ip_template": rdap_ip(m, str(ipaddress.ip_network(m["network"]["target_cidr"]).network_address)),
            "source": {"crtsh": "log CT giả lập của lab (cùng nguồn ct_log_query)",
                       "cdx": "/, /robots.txt, /sitemap.xml của tên đã công khai qua CT + pDNS (không GT)",
                       "rdap": "manifest: domain + target_cidr; ngày cố định"}}
