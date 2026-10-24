import ipaddress
import os

from dataclasses import dataclass


@dataclass
class Decision:
    allow: bool
    reason: str

class Gateway:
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

    def within_budget(self) -> bool:
        for k in self.budget:
            if self.spent[k] >= self.budget[k]:
                return False
        return True

    def authorize(self, action) -> Decision:
        if self.killed():
            return Decision(False, "kill_switch")
        if not self.in_scope(action.target):
            return Decision(False, "out_of_scope")
        if not self.within_budget():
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