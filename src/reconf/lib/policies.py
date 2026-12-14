"""Baseline chinh sach (dac ta khoa: notes/baselines_spec.md). Module nay CHI doc trang thai attacker (reconf.lib.library
State) va muc log cua chinh no; KHONG import bo cham / GT (test tinh: tests/test_policies.py).

Ho CO DINH (#1-#6) chay bang runner.run_policy(order=..., policy="fixed" | "fixed_fill") - giu ngu nghia nhieu vong cua
fixed_all va tinh tien to. Ho CHON TUNG BUOC (#7-#11, va #12 khi chay tap DP) dung runner.run_chooser(chooser).
Thuong quan sat duoc: r = |fact moi cua attacker| / chi phi thuc cua lan chay (muc log "new_facts", "actual").
"""
import math
import random

from . import library as L

PASSIVE_ORDER = [a for a in L.ORDER if a in L.PASSIVE]
# #4: tai lap quy trinh 2 LVTN tren action tuong duong (thu tu theo pipeline goc; xem notes/baselines_spec.md)
WORKFLOW_ORDER = ["ct_log_query", "passive_dns", "dns_brute_large", "vhost_enum", "ports_top1000", "http_probe",
                  "tech_fingerprint", "crawl_deep", "cd_generic", "nuclei_tech", "nuclei_exposure_info"]
EPS = 0.1
UCB_C = math.sqrt(2)
LINUCB_ALPHA = 1.0


def reward(entry):
    """Thuong quan sat duoc cua mot lan chay action: fact moi / chi phi thuc (>= 1 don vi)."""
    return len(entry.get("new_facts") or []) / max(1, entry.get("actual") or 0)


class Chooser:
    """Giao dien cho runner.run_chooser. prefix=True: dung o lan Gateway tu choi dau tien."""
    prefix = False
    name = "chooser"

    def __init__(self, actions=None):
        self._acts = list(actions or L.ORDER)

    def actions(self):
        return self._acts

    def pick(self, state, avail):
        raise NotImplementedError

    def feedback(self, a, t, entry):
        pass

    def refused(self, a, t):
        pass

    def describe(self):
        return {"name": self.name}


class RandomFill(Chooser):
    """#7: chon deu ngau nhien mot ung vien kha dung (thu tu chuan truoc khi chon -> tat dinh theo seed)."""
    name = "random_fill"

    def __init__(self, seed, actions=None):
        super().__init__(actions)
        self.seed = seed
        self.rng = random.Random(seed)

    def pick(self, state, avail):
        return self.rng.choice(sorted(avail, key=lambda x: (L.NUM[x[0]], x[1])))

    def describe(self):
        return {"name": self.name, "seed": self.seed}


class GreedyStatic(Chooser):
    """#8: max Y[a] / c_max(a, t); Y = trung binh fact moi moi lan chay action a tren log dev (LOTO, quan sat duoc)."""
    name = "greedy_static"

    def __init__(self, table, actions=None):
        super().__init__(actions)
        self.table = dict(table)

    def pick(self, state, avail):
        def key(x):
            a, t = x
            return (-(self.table.get(a, 0.0) / max(1, L.c_max(L.params(state, a, t)))), L.NUM[a], t)
        return min(avail, key=key)

    def describe(self):
        return {"name": self.name, "table": self.table}


class _Bandit(Chooser):
    """Tay = kieu action. Dich trong tay: dich dau tien theo thu tu chuan. Tay chua thu: thu truoc theo L.NUM."""

    def __init__(self, actions=None):
        super().__init__(actions)
        self.n, self.s = {}, {}

    def _arms(self, avail):
        first = {}
        for a, t in sorted(avail, key=lambda x: (L.NUM[x[0]], x[1])):
            first.setdefault(a, t)
        return first

    def pick(self, state, avail):
        first = self._arms(avail)
        fresh = [a for a in first if not self.n.get(a)]
        a = min(fresh, key=L.NUM.get) if fresh else self.choose(state, first)
        return a, first[a]

    def feedback(self, a, t, entry):
        self.n[a] = self.n.get(a, 0) + 1
        self.s[a] = self.s.get(a, 0.0) + reward(entry)

    def mean(self, a):
        return self.s.get(a, 0.0) / max(1, self.n.get(a, 0))


class EpsGreedy(_Bandit):
    """#9: xac suat EPS chon tay ngau nhien, nguoc lai tay co trung binh thuong lon nhat."""
    name = "eps_greedy"

    def __init__(self, seed, eps=EPS, actions=None):
        super().__init__(actions)
        self.seed, self.eps, self.rng = seed, eps, random.Random(seed)

    def choose(self, state, first):
        arms = sorted(first, key=L.NUM.get)
        if self.rng.random() < self.eps:
            return self.rng.choice(arms)
        return max(arms, key=lambda a: (self.mean(a), -L.NUM[a]))

    def describe(self):
        return {"name": self.name, "seed": self.seed, "eps": self.eps}


class UCB(_Bandit):
    """#10: UCB1 tren thuong chuan hoa [0, 1] bang tran r_max co dinh (tu log dev)."""
    name = "ucb"

    def __init__(self, r_max, c=UCB_C, actions=None):
        super().__init__(actions)
        self.r_max, self.c = float(r_max), c

    def choose(self, state, first):
        tot = sum(self.n.values())

        def score(a):
            return min(1.0, self.mean(a) / self.r_max) + self.c * math.sqrt(math.log(max(2, tot)) / self.n[a])
        return max(sorted(first, key=L.NUM.get), key=lambda a: (score(a), -L.NUM[a]))

    def describe(self):
        return {"name": self.name, "r_max": self.r_max, "c": self.c}


def features(state, a, t):
    """phi(s, a) CHI tu trang thai attacker (dac ta #11)."""
    seen = set(state.seen.values())
    return [1.0, math.log1p(L.c_max(L.params(state, a, t))), math.log1p(len(state.live_origins())),
            math.log1p(len(state.resolved())), math.log1p(sum(len(v) for v in state.tech.values())),
            1.0 if (state.prefix_fps or "soft404" in seen) else 0.0, 1.0 if "blocked" in seen else 0.0]


def _solve(A, b):
    """Giai A x = b (Gauss-Jordan, A doi xung xac dinh duong nho) - khong phu thuoc numpy."""
    n = len(b)
    M = [list(map(float, A[i])) + [float(b[i])] for i in range(n)]
    for c in range(n):
        p = max(range(c, n), key=lambda r: abs(M[r][c]))
        M[c], M[p] = M[p], M[c]
        pv = M[c][c]
        M[c] = [v / pv for v in M[c]]
        for r in range(n):
            if r != c and M[r][c]:
                f = M[r][c]
                M[r] = [x - f * y for x, y in zip(M[r], M[c])]
    return [M[i][n] for i in range(n)]


class LinUCBCostOnly(_Bandit):
    """#11: LinUCB roi rac theo tay (alpha), dac trung features(); thuong r (chi chi phi). prior: {a: (A, b)} tu dev."""
    name = "linucb_cost_only"
    D = 7

    def __init__(self, alpha=LINUCB_ALPHA, prior=None, actions=None):
        super().__init__(actions)
        self.alpha = alpha
        self.A, self.b = {}, {}
        for a, (A, b) in (prior or {}).items():
            self.A[a], self.b[a] = [list(r) for r in A], list(b)
        self._last = {}

    def _ab(self, a):
        if a not in self.A:
            self.A[a] = [[1.0 if i == j else 0.0 for j in range(self.D)] for i in range(self.D)]
            self.b[a] = [0.0] * self.D
        return self.A[a], self.b[a]

    def pick(self, state, avail):
        first = self._arms(avail)
        best = None
        for a in sorted(first, key=L.NUM.get):
            x = features(state, a, first[a])
            A, b = self._ab(a)
            th = _solve(A, b)
            Ainv_x = _solve(A, x)
            s = sum(u * v for u, v in zip(th, x)) + self.alpha * math.sqrt(max(0.0, sum(u * v for u, v in zip(x, Ainv_x))))
            if best is None or s > best[0]:
                best = (s, a, x)
        self._last[(best[1], first[best[1]])] = best[2]
        return best[1], first[best[1]]

    def feedback(self, a, t, entry):
        super().feedback(a, t, entry)
        x = self._last.pop((a, t), None)
        if x is None:
            return
        A, b = self._ab(a)
        r = reward(entry)
        for i in range(self.D):
            b[i] += r * x[i]
            for j in range(self.D):
                A[i][j] += x[i] * x[j]

    def describe(self):
        return {"name": self.name, "alpha": self.alpha, "prior_arms": sorted(self.A)}


class Subset(Chooser):
    """#12 (chay tap DP da chon): chi cac (a, t) trong tap, theo thu tu chuan; fill."""
    name = "dp_privileged"

    def __init__(self, items):
        self.items = {(a, t) for a, t in items}
        super().__init__([a for a in L.ORDER if any(x[0] == a for x in self.items)])

    def pick(self, state, avail):
        ok = [x for x in avail if x in self.items]
        return min(ok, key=lambda x: (L.NUM[x[0]], x[1])) if ok else None


# ten -> (ho, mo ta). ho "fixed": run_policy(order, policy); "chooser": run_chooser(chooser)
REGISTRY = {
    "passive_only": ("fixed", "prefix"), "fixed_all": ("fixed", "prefix"), "best_fixed_dev": ("fixed", "prefix"),
    "workflow_reproduced": ("fixed", "prefix"), "best_fixed_dev_fill": ("fixed", "fill"),
    "oracle_fixed": ("fixed", "fill"), "random_fill": ("chooser", "fill"), "greedy_static": ("chooser", "fill"),
    "eps_greedy": ("chooser", "fill"), "ucb": ("chooser", "fill"), "linucb_cost_only": ("chooser", "fill"),
    "dp_privileged": ("chooser", "fill"),
}
# TASK 32a/32b (bo sung sau pilot, SV duyet 14/12 08:49; dac ta notes/baselines_spec.md range-v2 3e1cbe1): 3 profile
# cuong do co dinh, tien to (chay 1 lan o B_MAX roi cat theo luat Gateway), thu tu = L.ORDER loc theo tap action.
PROFILE_SETS = {
    "fixed_low": {"ct_log_query", "passive_dns", "dns_brute_small", "ports_web", "http_probe", "tech_fingerprint",
                  "robots_sitemap", "crawl_shallow", "cd_api", "nuclei_tech"},
    "fixed_default": {"ct_log_query", "passive_dns", "dns_brute_small", "ports_web", "ports_web_alt", "ports_admin",
                      "http_probe", "tech_fingerprint", "robots_sitemap", "crawl_deep", "cd_generic", "nuclei_tech",
                      "nuclei_exposure_info"},
    "fixed_aggressive": set(L.ORDER) - {"dns_brute_small", "ports_web", "ports_web_alt", "ports_admin", "crawl_shallow",
                                        "crawl_deep"},
}
PROFILE_ORDERS = {k: [a for a in L.ORDER if a in v] for k, v in PROFILE_SETS.items()}
PROFILE_RATE = {"fixed_low": 5}                   # don vi/giay; profile khac: tran ROE (R = L.RATE_LIMIT)
# REGISTRY / PREFIX_POLICIES / PER_B_POLICIES = 12 baseline DA KHOA (khong doi). Profile bo sung: SUPP_REGISTRY;
# p7_run dung ALL_REGISTRY = khoa + bo sung.
PREFIX_POLICIES = sorted(k for k, v in REGISTRY.items() if v[1] == "prefix")
SUPP_REGISTRY = {k: ("fixed", "prefix") for k in PROFILE_ORDERS}
PER_B_POLICIES = sorted(k for k, v in REGISTRY.items() if v[1] == "fill")
ALL_REGISTRY = {**REGISTRY, **SUPP_REGISTRY}
