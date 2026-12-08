import ipaddress
import os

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
    return None


class Gateway:
    """Deny-by-default: kill switch -> scope -> ngan sach CUNG.

    Ngan sach (che do duy nhat): action chi duoc phep khi, voi MOI chieu k co trong budget,
    spent[k] + c_max(action)[k] <= budget[k]. c_max tinh tu tham so action (so dong wordlist, so cong, ...),
    nen tong chi phi da tieu khong bao gio vuot budget (khong co action cuoi "vuot tran")."""

    def __init__(self, allow_domains, allow_cidrs, budget=None, killfile="KILL"):
        self.allow_domains = [d.strip().lower() for d in allow_domains]
        self.allow_cidrs = [ipaddress.ip_network(c) for c in allow_cidrs]
        self.budget = budget or {}
        self.spent = {k: 0 for k in self.budget}
        self.killfile = killfile

    def in_scope(self, target: str) -> bool:
        target = target.strip().lower()
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            addr = None
        if addr is not None:
            return any(addr in net for net in self.allow_cidrs)
        return any(target == d or target.endswith("." + d) for d in self.allow_domains)

    def killed(self) -> bool:
        return os.path.exists(self.killfile)

    def charge(self, cost: dict):
        for k, v in cost.items():
            if k in self.spent:
                self.spent[k] += v

    def within_budget(self, action) -> bool:
        if not self.budget:
            return True
        cmax = cost_bound(action)
        if cmax is None:
            return False
        return all(self.spent[k] + cmax.get(k, 0) <= self.budget[k] for k in self.budget)

    def authorize(self, action) -> Decision:
        if self.killed():
            return Decision(False, "kill_switch")
        if not self.in_scope(action.target):
            return Decision(False, "out_of_scope")
        if self.budget and cost_bound(action) is None:
            return Decision(False, "unbounded_cost")
        if not self.within_budget(action):
            return Decision(False, "budget_exceeded")
        return Decision(True, "ok")

    def execute(self, action, runner, dry_run=False):
        decision = self.authorize(action)
        if not decision.allow:
            return decision, None
        if dry_run:
            return decision, None
        result = runner(action)
        return decision, result
