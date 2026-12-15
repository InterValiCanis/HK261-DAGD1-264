import ipaddress
import os
import threading
import time

from dataclasses import dataclass


@dataclass
class Decision:
    allow: bool
    reason: str


def _n_ports(spec: str) -> int:
    n = 0
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            n += int(hi) - int(lo) + 1
        else:
            n += 1
    return n


def cost_bound(action):
    """c_max(action): chi phi TOI DA action co the tieu, tinh TRUOC khi chay chi tu tham so.
    Tra {"requests": .., "wall_ms": ..} hoac None neu khong chan tren duoc (-> Gateway tu choi).
    Adapter phai bao dam chi phi thuc <= c_max (content_discovery: toi da max_rounds vong retry 429)."""
    p = action.params
    wall = int(action.timeout_s) * 1000
    if action.adapter == "lib":                 # thu vien P4: c_max TINH LAI tu tham so (khong tin truong khai bao)
        from reconf.lib.library import c_max
        try:
            return {"requests": int(c_max(p)), "wall_ms": wall}
        except (KeyError, TypeError):
            return None
    if "max_requests" in p:                     # can khai bao tuong minh (adapter gia lap/test)
        return {"requests": int(p["max_requests"]), "wall_ms": wall}
    name = action.name
    if name == "passive_dns" and "wordlist" in p:
        return {"requests": len(p["wordlist"]) + (1 if p.get("wildcard_filter", True) else 0), "wall_ms": wall}
    if name == "http_probe":
        return {"requests": 1, "wall_ms": wall}
    if name == "naabu" and "ports" in p:
        return {"requests": _n_ports(p["ports"]), "wall_ms": wall}
    if name == "content_discovery" and "wordlist" in p:
        rounds = int(p.get("max_rounds", 4))
        return {"requests": (len(p["wordlist"]) + 1) * rounds, "wall_ms": wall * rounds}
    if name == "nuclei":
        return {"requests": 1, "wall_ms": wall}
    if name in PASSIVE_ACTIONS:
        return {"requests": 1, "wall_ms": wall}
    return None


# Action loai THU DONG: chi doc nguon thu dong (vd. CT log), khong gui goi nao toi ha tang muc tieu.
PASSIVE_ACTIONS = frozenset({"ct_lookup"})


def is_passive(action) -> bool:
    if action.adapter == "lib":
        from reconf.lib.library import PASSIVE
        return action.name in PASSIVE
    return action.name in PASSIVE_ACTIONS


def bridge_gateways(cidrs):
    """Dia chi dau tien cua moi dai IP cho phep = gateway bridge cua mang lab = CHINH MAY HOST (mac dinh Docker).
    /31, /32 (IPv6 /127, /128): khong co gateway rieng -> khong suy."""
    out = set()
    for c in cidrs:
        n = ipaddress.ip_network(c)
        if n.num_addresses > 2:
            out.add(n.network_address + 1)
    return out


class Gateway:
    """Deny-by-default: kill switch -> passive_sources -> scope -> ngan sach CUNG.

    Ngan sach (che do duy nhat): action chi duoc phep khi, voi MOI chieu k co trong budget,
    spent[k] + c_max(action)[k] <= budget[k]. c_max tinh tu tham so action (so dong wordlist, so cong, ...),
    nen tong chi phi da tieu khong bao gio vuot budget (khong co action cuoi "vuot tran")."""

    def __init__(self, allow_domains, allow_cidrs, budget=None, killfile="KILL", passive_sources=None, rate_limit=None,
                 valid_from=None, valid_until=None, allowed_actions=None, allowed_protocols=None, concurrency=None,
                 max_bytes_per_request=None, clock=time.time, deny_ips=None):
        self.allow_domains = [d.strip().lower() for d in allow_domains]
        # ROE passive_sources (vd. ct.passive.lab): CHI action thu dong duoc truy cap; action thu dong CHI toi day.
        self.passive_sources = {h.strip().lower().rstrip(".") for h in (passive_sources or [])}
        self.allow_cidrs = [ipaddress.ip_network(c) for c in allow_cidrs]
        # Dia chi trong dai cho phep nhung NGOAI pham vi. MAC DINH luon gom gateway bridge (= may host) suy tu allow_cidrs;
        # deny_ips chi THEM dia chi, khong tat duoc mac dinh (TASK 37a 4c).
        self.deny_ips = bridge_gateways(allow_cidrs) | {ipaddress.ip_address(x) for x in (deny_ips or [])}
        self.budget = budget or {}
        self.spent = {k: 0 for k in self.budget}
        self.killfile = killfile
        # ROE tran toc do (don vi/giay): action PHAI khai bao params["rate"] <= rate_limit (cham hon duoc, nhanh hon: tu choi)
        self.rate_limit = rate_limit
        # TASK 32f (bo sung sau pilot, chi range-v2; None = hanh vi pilot): cua so thoi gian ROE (epoch s), danh sach
        # action/giao thuc duoc phep, concurrency, chan tren byte/don vi chi phi (c_max theo byte = requests x tran).
        self.valid_from, self.valid_until, self.clock = valid_from, valid_until, clock
        self.allowed_actions = None if allowed_actions is None else frozenset(allowed_actions)
        self.allowed_protocols = None if allowed_protocols is None else frozenset(allowed_protocols)
        self.concurrency = concurrency
        self.max_bytes_per_request = max_bytes_per_request
        self._inflight = 0
        self._lock = threading.Lock()

    def in_scope(self, target: str) -> bool:
        target = target.strip().lower()
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            addr = None
        if addr is not None:
            return addr not in self.deny_ips and any(addr in net for net in self.allow_cidrs)
        return any(target == d or target.endswith("." + d) for d in self.allow_domains)

    def killed(self) -> bool:
        return os.path.exists(self.killfile)

    def charge(self, cost: dict):
        for k, v in cost.items():
            if k in self.spent:
                self.spent[k] += v

    def cmax(self, action):
        """c_max moi chieu ngan sach: requests/wall_ms tu cost_bound; bytes = requests x max_bytes_per_request;
        wall_s = wall_ms / 1000."""
        c = cost_bound(action)
        if c is None:
            return None
        c = dict(c)
        if self.max_bytes_per_request is not None:
            c["bytes"] = c["requests"] * int(self.max_bytes_per_request)
        c["wall_s"] = c.get("wall_ms", 0) / 1000.0
        return c

    def _fits(self, cmax, keys):
        return all(self.spent[k] + cmax.get(k, 0) <= self.budget[k] for k in keys)

    def within_budget(self, action) -> bool:
        if not self.budget:
            return True
        cmax = self.cmax(action)
        if cmax is None:
            return False
        return self._fits(cmax, self.budget)

    def is_passive_source(self, target: str) -> bool:
        return target.strip().lower().rstrip(".") in self.passive_sources

    def in_window(self) -> bool:
        now = self.clock()
        return ((self.valid_from is None or now >= self.valid_from)
                and (self.valid_until is None or now < self.valid_until))

    def authorize(self, action) -> Decision:
        if self.killed():
            return Decision(False, "kill_switch")
        if not self.in_window():
            return Decision(False, "outside_roe_window")
        if self.allowed_actions is not None and action.name not in self.allowed_actions:
            return Decision(False, "action_not_allowed")
        if self.allowed_protocols is not None:
            from reconf.gateway.roe import protocols_of
            protos = protocols_of(action)
            if protos is None or not set(protos) <= self.allowed_protocols:
                return Decision(False, "protocol_not_allowed")
        to_passive = self.is_passive_source(action.target)
        if to_passive and not is_passive(action):
            return Decision(False, "active_on_passive_source")
        if is_passive(action) and not to_passive:
            return Decision(False, "passive_off_source")
        if not to_passive and not self.in_scope(action.target):
            return Decision(False, "out_of_scope")
        ips = (action.params or {}).get("ips")                 # dai IP: tung dia chi phai trong pham vi
        if ips is not None and not all(self.in_scope(str(x)) for x in ips):
            return Decision(False, "out_of_scope")
        if self.rate_limit is not None:
            r = action.params.get("rate")
            if not isinstance(r, (int, float)) or isinstance(r, bool) or not 0 < r <= self.rate_limit:
                return Decision(False, "rate_exceeds_roe")
        if self.budget and cost_bound(action) is None:
            return Decision(False, "unbounded_cost")
        if self.budget:
            cmax = self.cmax(action)
            if "bytes" in self.budget and not self._fits(cmax, ["bytes"]):
                return Decision(False, "byte_budget_exceeded")
            if not self._fits(cmax, [k for k in self.budget if k != "bytes"]):
                return Decision(False, "budget_exceeded")
        return Decision(True, "ok")

    def execute(self, action, runner, dry_run=False):
        decision = self.authorize(action)
        if not decision.allow:
            return decision, None
        if dry_run:
            return decision, None
        with self._lock:
            if self.concurrency is not None and self._inflight >= self.concurrency:
                return Decision(False, "concurrency_exceeded"), None
            self._inflight += 1
        try:
            result = runner(action)
        finally:
            with self._lock:
                self._inflight -= 1
        return decision, result
