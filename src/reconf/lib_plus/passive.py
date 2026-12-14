"""Thư viện "v2+passive" (TASK 34a, bổ sung sau pilot; KHÔNG dùng trong số liệu GĐ1): 2 action thụ động mới đặt NGOÀI
thư viện vòng 2 đã đóng băng (reconf.lib.library không đổi, library_config_sha256 6f995179… giữ nguyên).

- rdap_query  : GET http://rdap.passive.lab/domain/<domain> (RFC 9083) -> tên máy chủ tên (nameservers) trong ROE.
- archive_urls: GET http://web.archive.org/cdx/search/cdx?url=*.<domain>/*&output=json&fl=original&collapse=urlkey
                -> tên host trong ROE (domain_dns) + URL ứng viên (state.cands) cho origin tương ứng.

Cả hai: nhóm "passive", 1 request, đích = nguồn thụ động khai trong ROE (passive_sources), đi qua Gateway như action
Action(name, adapter="lib_plus", target=<fqdn nguồn>) — Gateway coi là thụ động (PASSIVE_ACTIONS) và chỉ cho tới nguồn
thụ động. Thực thi bằng worker kind "passive" (như ct_log_query). Mã băm riêng: plus_config_sha256().
"""
import hashlib
import json
import os
from urllib.parse import quote, urlsplit

from reconf.lib import library as L
from reconf.schema import Action

RDAP_HOST = "rdap.passive.lab"
ARCHIVE_HOST = "web.archive.org"
ACTIONS = {
    "rdap_query": {"num": 101, "group": "passive", "target": "domain", "pre": "luôn (domain trong ROE)",
                   "produces": ["domain_dns"], "source": RDAP_HOST},
    "archive_urls": {"num": 102, "group": "passive", "target": "domain", "pre": "luôn (domain trong ROE)",
                     "produces": ["domain_dns", "candidate_url"], "source": ARCHIVE_HOST},
}
ORDER_PLUS = ["rdap_query", "archive_urls"]
TIMEOUT_S = 30


def path_for(action, domain):
    if action == "rdap_query":
        return "/domain/" + quote(domain)
    return f"/cdx/search/cdx?url=*.{quote(domain)}/*&output=json&fl=original&collapse=urlkey"


def make_action(action, domain, rate=L.RATE_LIMIT):
    """Action đủ trường (schema.Action) cho Gateway: đích = nguồn thụ động, params có rate + max_requests = 1."""
    spec = ACTIONS[action]
    return Action(name=action, adapter="lib_plus", target=spec["source"],
                  params={"domain": domain, "path": path_for(action, domain), "rate": rate, "max_requests": 1},
                  preconditions=[spec["pre"]], expected_evidence=list(spec["produces"]), timeout_s=TIMEOUT_S,
                  retry=0, side_effects="none", tool_digest=plus_config_sha256())


def plan(state, action, domain, source_ip):
    """-> library.Plan kind worker/passive (như ct_log_query) + apply(res) ghi fact/tên/ứng viên."""
    spec = {"kind": "passive", "cap": 1, "scheme": "http", "connect": source_ip, "port": 80,
            "path": path_for(action, domain), "host": ACTIONS[action]["source"]}

    def apply(res):
        txt = (res or {}).get("body_head") or ""
        try:
            doc = json.loads(txt) if txt.strip() else None
        except ValueError:
            return
        if action == "rdap_query":
            for ns in (doc or {}).get("nameservers", []) if isinstance(doc, dict) else []:
                n = str(ns.get("ldhName", "")).lower().rstrip(".")
                state.add_name(n, "rdap")
                if state.in_scope_name(n):
                    state.add_fact("domain_dns", n, action)
            return
        rows = doc if isinstance(doc, list) else []
        if rows and rows[0] == ["original"]:
            rows = rows[1:]
        for r in rows:
            url = r[0] if isinstance(r, list) and r else None
            if not isinstance(url, str):
                continue
            u = urlsplit(url)
            host = (u.hostname or "").lower()
            if u.scheme not in ("http", "https") or not state.in_scope_name(host):
                continue
            state.add_name(host, "archive")
            state.add_fact("domain_dns", host, action)
            k = L.okey(u.scheme, host, u.port or {"http": 80, "https": 443}[u.scheme])
            state.cands.setdefault(k, set()).add((u.path or "/") + ("?" + u.query if u.query else ""))
    return L.Plan("worker", spec, apply)


def plus_config():
    src = open(os.path.abspath(__file__), "rb").read().replace(b"\r\n", b"\n")
    return {"base_library_config_sha256": L.library_config_sha256(), "actions": ACTIONS, "order_plus": ORDER_PLUS,
            "code_sha256": hashlib.sha256(src).hexdigest()}


def plus_config_sha256():
    return hashlib.sha256(json.dumps(plus_config(), sort_keys=True).encode()).hexdigest()
