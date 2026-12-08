import random
from dataclasses import dataclass, asdict
from types import MappingProxyType
from typing import Mapping, Optional

from reconf.schema import Action
from reconf.wet_slice import load_wordlist
from reconf.actions.passive_dns import DNSX_IMAGE
from reconf.actions.http_probe import HTTPX_IMAGE
from reconf.actions.naabu import NAABU_IMAGE
from reconf.actions.nuclei import NUCLEI_IMAGE

PASSIVE = frozenset({"passive_dns"})
ACTIVE = frozenset({"http_probe", "naabu", "content_discovery", "nuclei"})
KINDS = ("passive_dns", "http_probe", "naabu", "naabu_httpx", "content_discovery", "nuclei")
_KIND_ACTION = {"naabu_httpx": "http_probe"}

@dataclass(frozen=True)
class Intensity:
    rate_per_min: int = 60
    concurrency: int = 1
    dns_wordlist: str = "dns_common.txt"
    dns_wordlist_size: Optional[int] = None
    cd_wordlist: str = "content_discovery.txt"
    cd_wordlist_size: Optional[int] = None
    ports: str = "22,80,443,3306,8080,8443"
    wildcard_filter: bool = True
    cd_extensions: tuple = ()

TOP20 = "21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8000,8080,8081,8443,8888,9200"
# nmap top-100 TCP (= tap `-top-ports 100` mac dinh cua naabu, cung la top-100 bigRecon dung)
TOP100 = ("7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,144,179,199,389,427,443,444,"
          "445,465,513,514,515,543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1110,1433,1720,"
          "1723,1755,1900,2000,2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,"
          "5357,5432,5631,5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,8443,8888,9100,9999,10000,"
          "32768,49152,49153,49154,49155,49156,49157")
TOP10 = "21,22,23,25,80,110,139,443,445,3389"   # nmap --top-ports 10
WEBPORTS = "80,443,8000,8080,8443"              # chi cong Web pho bien, khong quet rong
BIGRECON_EXT = ("php", "asp", "aspx", "txt", "conf", "db", "sql", "json")
PROFILES = {
    "low": Intensity(rate_per_min=30, dns_wordlist_size=4, cd_wordlist_size=3, ports="80,443"),
    "default": Intensity(),
    "aggressive": Intensity(rate_per_min=300, cd_wordlist="content_discovery_ext.txt", ports=TOP20),
    "default_top10": Intensity(ports=TOP10),
    "webports": Intensity(ports=WEBPORTS),
    "historical_basic": Intensity(rate_per_min=300, ports="80,443"),
    "historical_moderate": Intensity(rate_per_min=300, cd_wordlist="content_discovery_ext.txt", ports=TOP20),
    "historical_comprehensive": Intensity(rate_per_min=300, cd_wordlist="content_discovery_ext.txt",
                                          ports=TOP100, cd_extensions=BIGRECON_EXT),
}

def with_extensions(words, exts):
    """Kieu dirsearch -e/-f cua bigRecon: giu tu goc, them w.ext cho tu chua co duoi."""
    return list(words) + [f"{w}.{e}" for w in words if w and "." not in w.rsplit("/", 1)[-1] for e in exts]

# Thu duy nhat policy duoc thay: fact da thu + cong mo (stdout naabu) + ngan sach con lai.
# Khong co truong telemetry/alert/footprint -> policy attacker-blind theo cau truc.
@dataclass(frozen=True)
class AttackerView:
    facts: Mapping
    open_ports: Mapping
    budget_left: Mapping

    def hosts(self):
        return sorted(f.value for k, f in self.facts.items() if k[0] == "domain_dns")

def freeze(facts, open_ports, budget_left):
    return AttackerView(MappingProxyType(dict(facts)),
                        MappingProxyType({h: tuple(p) for h, p in open_ports.items()}),
                        MappingProxyType(dict(budget_left)))

class Policy:
    """next(view) -> (kind, Action) | None. Chi nhan AttackerView; moi action phat toi da 1 lan."""
    name = "base"
    profile = "default"
    seeded = False

    def __init__(self, seeds, env, intensity=None, allowed=PASSIVE | ACTIVE):
        intensity = intensity or PROFILES[self.profile]
        if intensity.concurrency != 1:
            raise NotImplementedError("adapter hien chi chay concurrency=1 (httpx -t 1)")
        self.seeds, self.env, self.intensity = tuple(seeds), dict(env), intensity
        self.allowed = frozenset(allowed)
        self.issued = set()

    def next(self, view):
        raise NotImplementedError

    def describe(self):
        return {"name": self.name, "intensity": asdict(self.intensity), "allowed": sorted(self.allowed)}

    def expand(self, kind, view):
        if _KIND_ACTION.get(kind, kind) not in self.allowed:
            return []
        return [(kind, a) for a in getattr(self, "_" + kind)(view) if a.id not in self.issued]

    def candidates(self, view):
        return [c for k in KINDS for c in self.expand(k, view)]

    def _issue(self, kind, action):
        self.issued.add(action.id)
        return kind, action

    def _act(self, name, adapter, target, digest, timeout, **params):
        base = {"resolver": self.env["resolver"], "network": self.env["network"]}
        return Action(name=name, adapter=adapter, target=target, params={**base, **params},
                      side_effects="none", tool_digest=digest, timeout_s=timeout)

    def _passive_dns(self, view):
        wl = load_wordlist(self.intensity.dns_wordlist)[:self.intensity.dns_wordlist_size]
        extra = {} if self.intensity.wildcard_filter else {"wildcard_filter": False}
        return [self._act("passive_dns", "dnsx", z, DNSX_IMAGE, 30, wordlist=wl, **extra) for z in self.seeds]

    def _http_probe(self, view):
        return [self._act("http_probe", "httpx", h, HTTPX_IMAGE, 30, port=80) for h in view.hosts()]

    def _naabu(self, view):
        return [self._act("naabu", "naabu", h, NAABU_IMAGE, 60, ports=self.intensity.ports) for h in view.hosts()]

    def _naabu_httpx(self, view):
        # scheme do policy chon (khong de httpx tu thu): cong TLS quen thuoc -> https, con lai http.
        return [self._act("http_probe", "httpx", h, HTTPX_IMAGE, 30, port=p,
                          scheme="https" if p in TLS_PORTS else "http")
                for h in view.hosts() for p in view.open_ports.get(h, ()) if p != 80]

    def _content_discovery(self, view):
        wl = load_wordlist(self.intensity.cd_wordlist)[:self.intensity.cd_wordlist_size]
        if self.intensity.cd_extensions:
            wl = with_extensions(wl, self.intensity.cd_extensions)
        return [self._act("content_discovery", "httpx", h, HTTPX_IMAGE, 180,
                          wordlist=wl, rate_per_min=self.intensity.rate_per_min) for h in view.hosts()]

    def _nuclei(self, view):
        return [self._act("nuclei", "nuclei", h, NUCLEI_IMAGE, 60, templates_dir=self.env["templates_dir"])
                for h in view.hosts()]

# Thu tu buoc co dinh truoc khi chay; muc tieu cua buoc dien tu view luc toi buoc do.
class StepPolicy(Policy):
    steps = ()

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._queue, self._cursor = [], 0

    def describe(self):
        return {**super().describe(), "steps": list(self.steps)}

    def next(self, view):
        while not self._queue:
            if self._cursor >= len(self.steps):
                return None
            self._queue = self.expand(self.steps[self._cursor], view)
            self._cursor += 1
        return self._issue(*self._queue.pop(0))

FULL = ("passive_dns", "http_probe", "naabu", "naabu_httpx", "content_discovery", "nuclei")
TLS_PORTS = frozenset({443, 8443, 9443})

class PassiveOnly(StepPolicy):
    name, steps = "passive_only", ("passive_dns",)

class FixedLow(StepPolicy):
    name, profile, steps = "fixed_low", "low", FULL

class FixedDefault(StepPolicy):
    name, profile, steps = "fixed_default", "default", FULL

class FixedAggressive(StepPolicy):
    name, profile, steps = "fixed_aggressive", "aggressive", FULL

# Baseline lich su: tai lap WORKFLOW (khong chep ma Go) cua hai cong cu tien nhiem
#   - nguyenminhlinh/recon (autorecon): preset basic/moderate/comprehensive, pipeline
#     subdomain -> port/service -> tech -> dir/url -> vuln, chay het moi buoc.
#   - Ptchakra/bigRecon: naabu top-100 -> httpx -> dirsearch -e php,asp,aspx,txt,conf,db,sql,json -> nuclei.
# Triet ly "run everything": khong doc budget/footprint; budget chi cat cut qua Gateway nhu moi policy.
# Khac ban goc (co chu dich, do range dong):
#   - OSINT (amass/subfinder, crt.sh) + wordlist trieu dong -> co lai thanh brute-force DNS dns_common.
#   - fetch_url/crawl (waybackurls, gau, katana) -> ngoai lab, khong tai lap; chi giu dir brute-force.
#   - Chay TUAN TU (concurrency=1) thay vi song song: chi doi wall-time, khong doi coverage/so alert.
#   - nuclei: toan bo template co trong range (= template da pin).
class AutoReconHistorical(StepPolicy):
    name, profile, steps = "auto_recon_historical", "historical_comprehensive", FULL
    PRESETS = ("basic", "moderate", "comprehensive")

    def __init__(self, seeds, env, preset="comprehensive", **k):
        if preset not in self.PRESETS:
            raise ValueError(preset)
        k.setdefault("intensity", PROFILES["historical_" + preset])
        super().__init__(seeds, env, **k)
        self.preset = preset

    def describe(self):
        return {**super().describe(), "preset": self.preset,
                "provenance": ["github.com/nguyenminhlinh/recon", "github.com/Ptchakra/bigRecon"]}

# Doi chung ngay tho: moi buoc chon ngau nhien LOAI action hop le, roi ngau nhien MUC TIEU. Khong hoc.
class RandomPolicy(Policy):
    name, seeded = "random", True

    def __init__(self, seeds, env, seed=0, **k):
        super().__init__(seeds, env, **k)
        self.seed, self.rng = seed, random.Random(seed)

    def describe(self):
        return {**super().describe(), "seed": self.seed}

    def next(self, view):
        cands = self.candidates(view)
        if not cands:
            return None
        names = sorted({a.name for _, a in cands})
        name = self.rng.choice(names)
        pool = sorted((c for c in cands if c[1].name == name), key=lambda c: (c[1].target, str(c[1].params.get("port"))))
        return self._issue(*self.rng.choice(pool))

class DefaultTop10(StepPolicy):
    name, profile, steps = "default_top10", "default_top10", FULL

class FixedWebports(StepPolicy):
    name, profile, steps = "fixed_webports", "webports", FULL

# Bandit epsilon-greedy theo LOAI action. Phan thuong chi tu thu attacker thay duoc:
# so fact moi / so request ton (delta budget_left) cua action truoc. Khoi tao lac quan: thu moi loai 1 lan.
class EpsGreedyBandit(Policy):
    name, seeded = "bandit_eps", True

    def __init__(self, seeds, env, seed=0, eps=0.1, **k):
        super().__init__(seeds, env, **k)
        self.seed, self.eps, self.rng = seed, eps, random.Random(seed)
        self.q, self.n, self._last = {}, {}, None

    def describe(self):
        return {**super().describe(), "seed": self.seed, "eps": self.eps, "reward": "new_facts/request"}

    def next(self, view):
        if self._last:
            kind, nf, left = self._last
            spent = left - view.budget_left.get("requests", 0)
            r = (len(view.facts) - nf) / max(spent, 1)
            self.n[kind] = self.n.get(kind, 0) + 1
            self.q[kind] = self.q.get(kind, 0.0) + (r - self.q.get(kind, 0.0)) / self.n[kind]
        cands = self.candidates(view)
        if not cands:
            return None
        arms = [k for k in KINDS if any(c[0] == k for c in cands)]
        untried = [k for k in arms if k not in self.n]
        if untried:
            kind = untried[0]
        elif self.rng.random() < self.eps:
            kind = self.rng.choice(arms)
        else:
            kind = max(arms, key=lambda k: (self.q[k], -KINDS.index(k)))
        pool = sorted((c for c in cands if c[0] == kind), key=lambda c: (c[1].target, str(c[1].params.get("port"))))
        self._last = (kind, len(view.facts), view.budget_left.get("requests", 0))
        return self._issue(*self.rng.choice(pool))

# Prior TINH cua operator (fact moi ky vong / action), quyet dinh truoc khi chay, KHONG cap nhat.
STATIC_YIELD = {"passive_dns": 4.0, "http_probe": 2.0, "naabu_httpx": 2.0,
                "content_discovery": 2.0, "nuclei": 0.3, "naabu": 0.1}
YIELD_THRESHOLD = 0.05   # chi lam neu >= 1 fact ky vong / 20 request

class GreedyStaticYield(Policy):
    name = "greedy_static_yield"

    def __init__(self, seeds, env, table=STATIC_YIELD, threshold=YIELD_THRESHOLD, **k):
        super().__init__(seeds, env, **k)
        self.table, self.threshold = dict(table), threshold

    def static_cost(self, kind, action):
        p = action.params
        if kind == "passive_dns": return len(p["wordlist"])
        if kind == "content_discovery": return len(p["wordlist"]) + 1
        if kind == "naabu": return len([x for x in p["ports"].split(",") if x])
        return 1

    def score(self, kind, action):
        return self.table[kind] / self.static_cost(kind, action)

    def describe(self):
        i = self.intensity
        cost = {"passive_dns": len(load_wordlist(i.dns_wordlist)[:i.dns_wordlist_size]), "http_probe": 1,
                "naabu_httpx": 1, "content_discovery": len(load_wordlist(i.cd_wordlist)[:i.cd_wordlist_size]) + 1,
                "nuclei": 1, "naabu": len(i.ports.split(","))}
        return {**super().describe(), "threshold": self.threshold,
                "yield_table": {k: {"yield": self.table[k], "static_cost": cost[k],
                                    "yield_per_req": round(self.table[k] / cost[k], 4)} for k in KINDS}}

    def next(self, view):
        left = view.budget_left.get("requests", float("inf"))
        scored = [(self.score(k, a), KINDS.index(k), a.target, str(a.params.get("port")), k, a)
                  for k, a in self.candidates(view)
                  if self.static_cost(k, a) <= left and self.score(k, a) >= self.threshold]
        if not scored:
            return None
        best = min(scored, key=lambda s: (-s[0], s[1], s[2], s[3]))
        return self._issue(best[4], best[5])

POLICIES = {p.name: p for p in (PassiveOnly, FixedLow, FixedDefault, FixedAggressive, RandomPolicy,
                                GreedyStaticYield, AutoReconHistorical, DefaultTop10, EpsGreedyBandit, FixedWebports)}
