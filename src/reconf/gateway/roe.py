"""ROE đầy đủ (TASK 32f, bổ sung sau pilot, SV duyệt 14/12 08:49) — CHỈ range-v2, không đổi manifest/thư viện đã đóng băng.

Manifest biến thể chỉ mang phần phạm vi (allow_domains, allow_cidrs, passive_sources). Lớp này dựng ROE đầy đủ quanh phần đó:
owner, valid_from/valid_until (ISO 8601, UTC), allowed_actions, allowed_protocols, budget theo từng chiều (requests, bytes,
wall_s), rate_limit, concurrency = 1, stop_conditions, max_bytes_per_request (chặn trên byte của 1 đơn vị chi phí, dùng cho
c_max theo byte). Gateway nhận các trường qua gateway_kwargs(roe) và từ chối: ngoài cửa sổ thời gian ("outside_roe_window"),
action không liệt kê ("action_not_allowed"), giao thức không liệt kê ("protocol_not_allowed"), vượt ngân sách byte
("byte_budget_exceeded"), vượt concurrency ("concurrency_exceeded").
"""
import datetime as _dt
import ipaddress

REQUIRED = ("owner", "valid_from", "valid_until", "allow_domains", "allow_cidrs", "passive_sources", "allowed_actions",
            "allowed_protocols", "budget", "rate_limit", "concurrency", "stop_conditions", "max_bytes_per_request")
PROTOCOLS = ("dns", "tcp", "tls", "http", "https")
# Điều kiện dừng Gateway cưỡng chế (mọi ROE phải khai đủ)
STOP_REQUIRED = ("kill_switch", "budget_exhausted", "roe_expired")
# Nhóm action thư viện -> giao thức (một action có thể dùng nhiều giao thức: tất cả phải được phép)
GROUP_PROTOCOLS = {"passive": ("https",), "dns": ("dns", "http"), "tls": ("tls",), "ports": ("tcp",),
                   "http": ("http", "https"), "crawl": ("http", "https"), "js": ("http", "https"),
                   "cd": ("http", "https"), "nuclei": ("http", "https"), "dirlist": ("http", "https")}
# Action không thuộc thư viện (adapter thử nghiệm / test)
NAME_PROTOCOLS = {"http_probe": ("http", "https"), "naabu": ("tcp",), "passive_dns": ("dns",),
                  "content_discovery": ("http", "https"), "nuclei": ("http", "https"), "ct_lookup": ("https",)}
# Chặn trên byte của 1 đơn vị chi phí: thân đọc tới DOC_CAP (4 MiB, tài liệu JS/OpenAPI/sitemap) + 16 KiB header/khung
DEFAULT_MAX_BYTES_PER_REQUEST = 4 * 1024 * 1024 + 16 * 1024


def parse_ts(s):
    """ISO 8601 -> epoch giây; thiếu múi giờ coi là UTC."""
    t = _dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    if t.tzinfo is None:
        t = t.replace(tzinfo=_dt.timezone.utc)
    return t.timestamp()


def iso(ts):
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def protocols_of(action):
    if action.adapter == "lib":
        from reconf.lib.library import GROUP
        g = GROUP.get(action.name)
        return GROUP_PROTOCOLS.get(g) if g else None
    return NAME_PROTOCOLS.get(action.name)


def full_roe(scope, *, owner, valid_from, valid_until, allowed_actions, budget, rate_limit,
             allowed_protocols=PROTOCOLS, concurrency=1, stop_conditions=STOP_REQUIRED,
             max_bytes_per_request=DEFAULT_MAX_BYTES_PER_REQUEST):
    """scope = manifest['roe'] (allow_domains, allow_cidrs, passive_sources) — sao chép, không sửa manifest."""
    return {"owner": owner, "valid_from": valid_from, "valid_until": valid_until,
            "allow_domains": list(scope["allow_domains"]), "allow_cidrs": list(scope["allow_cidrs"]),
            "passive_sources": list(scope.get("passive_sources", [])), "allowed_actions": list(allowed_actions),
            "allowed_protocols": list(allowed_protocols), "budget": dict(budget), "rate_limit": rate_limit,
            "concurrency": concurrency, "stop_conditions": list(stop_conditions),
            "max_bytes_per_request": max_bytes_per_request}


def default_roe(m, L, budget_requests, now, hours=24, owner="range-v2 lab owner (đồ án GĐ1)"):
    """ROE đầy đủ mặc định cho biến thể m với thư viện L: mọi action của L.ORDER, trần tốc độ L.RATE_LIMIT,
    ngân sách byte = budget_requests × max_bytes_per_request (chặn trên tương ứng), wall = 24 h."""
    return full_roe(m["roe"], owner=owner, valid_from=iso(now), valid_until=iso(now + hours * 3600),
                    allowed_actions=list(L.ORDER), rate_limit=L.RATE_LIMIT,
                    budget={"requests": budget_requests,
                            "bytes": budget_requests * DEFAULT_MAX_BYTES_PER_REQUEST,
                            "wall_s": hours * 3600})


def validate(roe, known_actions=None):
    """Kiểm trường ROE -> list[(tên kiểm, ok, chi tiết)]."""
    c = []
    miss = [k for k in REQUIRED if k not in roe]
    c.append(("đủ trường ROE", not miss, "thiếu: " + ", ".join(miss) if miss else f"{len(REQUIRED)} trường"))
    if miss:
        return c
    c.append(("owner khác rỗng", bool(str(roe["owner"]).strip()), str(roe["owner"])))
    try:
        a, b = parse_ts(roe["valid_from"]), parse_ts(roe["valid_until"])
        c.append(("valid_from < valid_until", a < b, f"{roe['valid_from']} → {roe['valid_until']}"))
    except (TypeError, ValueError) as ex:
        c.append(("valid_from < valid_until", False, f"thời điểm không hợp lệ: {ex}"))
    try:
        nets = [ipaddress.ip_network(x) for x in roe["allow_cidrs"]]
        c.append(("allow_cidrs hợp lệ", bool(nets), ", ".join(roe["allow_cidrs"])))
    except ValueError as ex:
        c.append(("allow_cidrs hợp lệ", False, str(ex)))
    c.append(("allow_domains khác rỗng", bool(roe["allow_domains"]), ", ".join(roe["allow_domains"])))
    acts = roe["allowed_actions"]
    unknown = [x for x in acts if known_actions is not None and x not in known_actions]
    c.append(("allowed_actions khác rỗng, đều thuộc thư viện", bool(acts) and not unknown,
              f"{len(acts)} action" + (f"; lạ: {', '.join(unknown)}" if unknown else "")))
    badp = [p for p in roe["allowed_protocols"] if p not in PROTOCOLS]
    c.append(("allowed_protocols hợp lệ", bool(roe["allowed_protocols"]) and not badp,
              ", ".join(roe["allowed_protocols"])))
    bud = roe["budget"]
    okb = (isinstance(bud, dict) and {"requests", "bytes"} <= set(bud)
           and all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in bud.values()))
    c.append(("budget theo chiều (requests, bytes > 0)", okb, ", ".join(f"{k}={v}" for k, v in sorted(bud.items()))))
    r = roe["rate_limit"]
    c.append(("rate_limit > 0", isinstance(r, (int, float)) and not isinstance(r, bool) and r > 0, f"{r}/s"))
    c.append(("concurrency = 1", roe["concurrency"] == 1, str(roe["concurrency"])))
    sc = [s for s in STOP_REQUIRED if s not in roe["stop_conditions"]]
    c.append(("stop_conditions đủ", not sc, ", ".join(roe["stop_conditions"]) + (f"; thiếu: {', '.join(sc)}" if sc else "")))
    mb = roe["max_bytes_per_request"]
    c.append(("max_bytes_per_request > 0", isinstance(mb, int) and mb > 0, str(mb)))
    return c


def gateway_kwargs(roe):
    """Tham số Gateway từ ROE đầy đủ (dùng cùng allow_domains/allow_cidrs)."""
    return {"budget": dict(roe["budget"]), "passive_sources": roe["passive_sources"], "rate_limit": roe["rate_limit"],
            "valid_from": parse_ts(roe["valid_from"]), "valid_until": parse_ts(roe["valid_until"]),
            "allowed_actions": roe["allowed_actions"], "allowed_protocols": roe["allowed_protocols"],
            "concurrency": roe["concurrency"], "max_bytes_per_request": roe["max_bytes_per_request"]}
