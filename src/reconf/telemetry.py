import json

_CRS_META = {"949110", "949111", "980130", "980140"}
_SEV_NAME = {"0":"EMERGENCY","1":"ALERT","2":"CRITICAL","3":"ERROR",
             "4":"WARNING","5":"NOTICE","6":"INFO","7":"DEBUG"}

def _json_lines(lines):
    for line in lines:
        line = line.strip()
        if not line:
            continue
        i = line.find("{")
        if i < 0:
            continue
        try:
            yield json.loads(line[i:])
        except json.JSONDecodeError:
            continue

# ---- WAF (ModSecurity audit JSON) ----
def collect_waf_alerts(lines, include_meta=False):
    alerts = {}
    for rec in _json_lines(lines):
        tx = rec.get("transaction")
        if not tx:
            continue
        for m in tx.get("messages", []):
            d = m.get("details", {})
            rule = d.get("ruleId", "?")
            if not include_meta and rule in _CRS_META:
                continue
            sev = _SEV_NAME.get(str(d.get("severity", "")), str(d.get("severity", "")))
            key = f"waf:{rule}|{sev}"
            alerts[key] = alerts.get(key, 0) + 1
    return alerts

# ---- IDS (Suricata eve.json) ----
def collect_ids_alerts(lines):
    alerts = {}
    seen = set()
    for rec in _json_lines(lines):
        if rec.get("event_type") != "alert":
            continue
        a = rec.get("alert", {})
        sig = a.get("signature_id")
        sev = a.get("severity")
        # dedup -i any double-capture: cung 5-tuple + signature -> 1
        k = (rec.get("src_ip"), rec.get("src_port"),
             rec.get("dest_ip"), rec.get("dest_port"),
             rec.get("proto"), sig)
        if k in seen:
            continue
        seen.add(k)
        key = f"ids:{sig}|{sev}"
        alerts[key] = alerts.get(key, 0) + 1
    return alerts

# ---- Zeek (passive monitor: conn/http/dns TSV) ----
def _zeek_records(lines):
    fields = None
    for line in lines:
        line = line.rstrip("\n")
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if not line or line.startswith("#"):
            continue
        if fields is None:
            continue
        yield dict(zip(fields, line.split("\t")))

def collect_zeek_notices(notice_lines=()):
    """notice.log -> {"zeek:notice|<note>": n}. Runner hien KHONG nap notice.log (khong doi view zeek)."""
    out = {}
    for rec in _zeek_records(notice_lines):
        k = f"zeek:notice|{rec.get('note', '?')}"
        out[k] = out.get(k, 0) + 1
    return out

def collect_zeek_events(http_lines=(), dns_lines=()):
    out = {}
    for rec in _zeek_records(http_lines):
        k = f"zeek:http|{rec.get('method','?')}"
        out[k] = out.get(k, 0) + 1
    for rec in _zeek_records(dns_lines):
        qt = rec.get("qtype_name") or rec.get("qtype") or "?"
        k = f"zeek:dns|{qt}"
        out[k] = out.get(k, 0) + 1
    return out