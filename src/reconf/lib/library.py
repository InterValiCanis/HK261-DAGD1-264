"""Thu vien 24 action nguyen tu (P4): c_max tat dinh tu tham so, tien dieu kien CHI tren trang thai attacker
(fact da co / quan sat cua chinh attacker - KHONG BAO GIO doc GT), dau ra cong cu -> fact CHI qua reconf.classify (Q1).

Don vi chi phi: 1 HTTP request = 1 truy van DNS = 1 probe toi 1 cong = 1 bat tay TLS = 1 don vi; retry co dinh = 0.
Action thu dong (ct_log_query, passive_dns) chi doc nguon thu dong (ROE passive_sources, ngoai pham vi chu dong).
"""
import hashlib, json, os, re
from urllib.parse import urljoin, urlsplit

from reconf.classify import BODY_CAP  # noqa: F401  (tran chung)
from reconf.classify import (classify, fingerprint, is_listing, listing_entries, header_versions, NX_TOKEN, policy_label,
                             nx_suffixes, PREFIX_K, PREFIX_MAX, PREFIX_PROBES, prefix_candidates, prefix_probe_paths,
                             prefix_fingerprint, SIBLING_K, SIBLING_MAX, SIBLING_PROBES, sibling_candidates,
                             sibling_probe_paths, sibling_fingerprint, SLASH_PROBES, slash_paths, slash_fingerprint,
                             needs_slash)
from reconf.schema.canonical import canon_service, canon_url
from reconf.lib import resources as RS

DOC_CAP = 4 * 1024 * 1024     # = scripts/labhttp.DOC_CAP: tai lieu phan tich nguyen khoi (OpenAPI/sitemap/robots/JS)

TLS_PORTS = (443, 8443, 9443)
NON_HTTP = {22, 53, 3306, 5432, 6379}
PORT_SETS = {"ports_web": [80, 443], "ports_web_alt": [3000, 5000, 8000, 8080, 8443, 9000, 9001],
             "ports_admin": [22, 3306, 5432, 6379, 9200]}
# vong 2 (TASK 22 muc 6, SV duyet 11/12 ~17:03): quet dai IP KHAI TRONG ROE (allow_cidrs) - tai dung cong web + web_alt
SWEEP_PORTS = sorted(set(PORT_SETS["ports_web"]) | set(PORT_SETS["ports_web_alt"]))
SWEEP_MAX_ADDR = 1024                   # dai lon hon -> khong quet (c_max <= 1024 x len(SWEEP_PORTS))
OPENAPI_PATHS = ["/openapi.json", "/openapi.yaml", "/swagger.json", "/v2/api-docs", "/v3/api-docs", "/api-docs"]
STATIC_EXT = (".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf",
              ".eot", ".map", ".webp", ".avif", ".bmp")
# so duong dan ngau nhien hieu chuan van tay soft-404 (goc, .html, nhieu doan) neu origin chua co van tay; = BEHAVIOR_MIN
# (van tay hanh vi can >= 3). Chi phi CONG vao c_max cua action dung chung (tech_fingerprint, cd_*).
CALIB = 3

# ---------------------------------------------------------------- dinh nghia action (thu tu = so thu tu de bai)
SPEC = [
    # (so, ten, nhom, loai muc tieu, tien dieu kien (mo ta), san sinh)
    (1, "ct_log_query", "passive", "domain", "luon (domain trong ROE)", ["domain_dns"]),
    (2, "passive_dns", "passive", "domain", "luon (domain trong ROE)", ["domain_dns"]),
    (3, "dns_brute_small", "dns", "domain", "luon", ["domain_dns", "ip", "service:dns"]),
    (4, "dns_brute_large", "dns", "domain", "luon", ["domain_dns", "ip", "service:dns"]),
    (5, "tls_san", "tls", "name_port", "ten da phan giai + cong TLS (443/8443/9443) mo", ["domain_dns"]),
    (6, "ports_web", "ports", "ip", "IP trong pham vi da biet", ["open_port"]),
    (7, "ports_web_alt", "ports", "ip", "IP trong pham vi da biet", ["open_port"]),
    (8, "ports_admin", "ports", "ip", "IP trong pham vi da biet", ["open_port"]),
    (9, "ports_top1000", "ports", "ip", "IP trong pham vi da biet", ["open_port", "service:dns"]),
    (10, "http_probe", "http", "origin", "cong mo (khong thuoc 22/53/3306/5432/6379) tren IP cua ten/IP",
     ["service", "live_origin", "endpoint:/", "technology", "exposure:header"]),
    (11, "tech_fingerprint", "http", "origin", "origin song (http_probe tra exists)", ["technology", "soft404_fp"]),
    (12, "robots_sitemap", "http", "origin", "origin song", ["endpoint", "candidate_url"]),
    (13, "crawl_shallow", "crawl", "origin", "origin song", ["endpoint", "candidate_url", "js_url", "exposure"]),
    (14, "crawl_deep", "crawl", "origin", "origin song", ["endpoint", "candidate_url", "js_url", "exposure"]),
    (15, "js_link_extract", "js", "origin", "origin co URL JS da biet (tu crawl)", ["candidate_url"]),
    (16, "openapi_probe", "http", "origin", "origin song", ["endpoint", "exposure:api_docs", "candidate_url"]),
    (17, "cd_generic", "cd", "origin", "origin song", ["endpoint", "exposure"]),
    (18, "cd_api", "cd", "origin", "origin song", ["endpoint", "exposure"]),
    (19, "cd_admin", "cd", "origin", "origin song", ["endpoint", "exposure"]),
    (20, "cd_backup_config", "cd", "origin", "origin song", ["endpoint", "exposure"]),
    (21, "cd_tech_specific", "cd", "origin", "origin song + cong nghe DA nhan dien thuoc {wordpress,node,php,go}",
     ["endpoint", "exposure"]),
    (22, "vhost_enum", "http", "ip_port", "cong web mo tren IP (dich vu http/https da biet)", ["domain_dns"]),
    (23, "nuclei_tech", "nuclei", "origin", "origin song", ["technology", "endpoint"]),
    (24, "nuclei_exposure_info", "nuclei", "origin", "origin song", ["exposure", "endpoint"]),
    # vong 1 (range/catalog/library_changelog.md)
    (25, "crawl_deep_large", "crawl", "origin", "origin song", ["endpoint", "candidate_url", "js_url", "exposure"]),
    (26, "dirlist_expand", "dirlist", "origin", "origin co trang liet ke thu muc da nhan dien (Q1 is_listing)",
     ["endpoint", "exposure", "listing_dir"]),
    # vong 2 (TASK 22 muc 6)
    (27, "ip_sweep", "ports", "cidr", "dai IP khai trong ROE (allow_cidrs), <= SWEEP_MAX_ADDR dia chi", ["ip", "open_port"]),
    # vong 2 (TASK 25a-c): GET duong dan TRICH tu JS / spec OpenAPI / chi muc REST / JSON (ngan sach rieng, khong tranh
    # tran trang cua crawl) + tai lieu API (DOC_CAP) phat hien duoc
    (28, "extracted_verify", "http", "origin", "origin co duong dan trich (JS/spec/JSON) chua kiem hoac tai lieu API chua doc",
     ["endpoint", "exposure", "candidate_url"]),
]
NUM = {s[1]: s[0] for s in SPEC}
GROUP = {s[1]: s[2] for s in SPEC}
PASSIVE = frozenset({"ct_log_query", "passive_dns"})
ROUND0_ORDER = ["ct_log_query", "passive_dns", "dns_brute_small", "dns_brute_large", "ports_web", "ports_web_alt",
                "ports_admin", "ports_top1000", "http_probe", "tls_san", "vhost_enum", "tech_fingerprint",
                "robots_sitemap", "crawl_shallow", "openapi_probe", "js_link_extract", "crawl_deep", "cd_generic",
                "cd_api", "cd_admin", "cd_backup_config", "cd_tech_specific", "nuclei_tech", "nuclei_exposure_info"]
ORDER = ["ct_log_query", "passive_dns", "dns_brute_small", "dns_brute_large", "ip_sweep", "ports_web", "ports_web_alt",
         "ports_admin", "ports_top1000", "http_probe", "tls_san", "vhost_enum", "tech_fingerprint", "robots_sitemap",
         "crawl_shallow", "openapi_probe", "js_link_extract", "extracted_verify", "crawl_deep", "crawl_deep_large",
         "cd_generic", "cd_api", "cd_admin", "cd_backup_config", "cd_tech_specific", "dirlist_expand", "nuclei_tech", "nuclei_exposure_info"]
CD_LIST = {"cd_generic": "cd_generic", "cd_api": "cd_api", "cd_admin": "cd_admin", "cd_backup_config": "cd_backup_config"}
CRAWL = {"crawl_shallow": (1, 20), "crawl_deep": (3, 100), "crawl_deep_large": (5, 500)}
# vong 2 (TASK 25a): KHONG tran so file JS / origin (nhu katana -jc): js_link_extract tai MOI file JS da tham chieu (crawl
# + chunk import tuong doi); c_max = so file trong danh sach tai thoi diem lap ke hoach (biet truoc khi chay).
# Vong 1: 30 -> 100 file; vong 2 (TASK 22) +100 chunk -> bo ca hai tran.
JS_MAX = None
JS_CAP_RULE = "all_referenced"
DOC_EXT = (".json", ".yaml", ".yml")    # duong dan trich co duoi tai lieu -> tai DOC_CAP va doc nhu tai lieu API
# dirlist_expand: GET moi muc cua trang liet ke (<= max_entries / thu muc), de quy <= max_depth cap
# (cap 1 = muc cua thu muc da biet, cap 2 = muc cua thu muc con la trang liet ke, toi da max_subdirs thu muc con).
DIRLIST = {"max_dirs": 10, "max_entries": 200, "max_depth": 2, "max_subdirs": 10}
# ROE (P4 quyet dinh A): tran toc do R don vi/giay cho MOI action, moi che do. Cung don vi voi chi phi
# (1 HTTP request = 1 truy van DNS = 1 probe cong = 1 bat tay TLS). Cuong che: token bucket trong worker (dung luong
# 1 token -> moi cua so 1 s <= R+1), Nuclei -rl R; Gateway tu choi chinh sach dat R' > R. Ly do: Juice Shop (digest
# ghim) chet 'JavaScript heap out of memory' khi > ~50 request/s lien tuc (exports/p4/diag/juice_fixture.json).
RATE_LIMIT = 40
WORKER_BURST = 1                        # dung luong bucket worker (token) -> nguong kiem worker = R + 1
# NGOAI LE DA KHAI BAO: bo gioi han -rl cua Nuclei la cua so CO DINH (nap du R token moi giay) -> dinh tuc thoi
# toi 2R trong cua so truot 1 s (t04-s1: 79-80/s o -rl 40). Giu -rl R (quyet dinh P4); nguong kiem Nuclei = 2R + 1.
NUCLEI_RATE_ACTIONS = ("nuclei_tech", "nuclei_exposure_info")
# action tra LO phan hoi tren mot origin -> buoc van tay theo tien to (reconf.classify.prefix_candidates): <= PREFIX_MAX
# tien to x PREFIX_PROBES duong dan ngau nhien, gui SAU lo chinh, chi phi cong vao c_max cua chinh action.
PREFIX_ACTIONS = frozenset(set(CD_LIST) | {"cd_tech_specific", "dirlist_expand", "extracted_verify"} | set(CRAWL) |
                           set(NUCLEI_RATE_ACTIONS))
PREFIX_COST = PREFIX_PROBES * PREFIX_MAX
SIBLING_COST = SIBLING_PROBES * SIBLING_MAX
# action lap van tay goc cua origin -> them buoc dang '/' cuoi (SLASH_PROBES) khi mau ngau nhien dang khong '/' deu 3xx
SLASH_ACTIONS = frozenset({"tech_fingerprint", "cd_tech_specific"} | set(CD_LIST))
SLASH_COST = SLASH_PROBES


def step_cost(action):
    """Chi phi CO DINH cua buoc hieu chuan sau lo chinh (cong vao c_max): tien to + anh em chuoi + dang '/' cuoi.
    TASK 28: x RETRY_MULT (moi request cua buoc co the bi 429 va thu lai 1 lan)."""
    return (((PREFIX_COST + SIBLING_COST) if action in PREFIX_ACTIONS else 0) +
            (SLASH_COST if action in SLASH_ACTIONS else 0)) * RETRY_MULT


# VONG 2 (TASK 14): Nuclei -rl NUCLEI_RL = (R - NUCLEI_DNS_MAX) // 2: cua so co dinh -> 2 cum <= 2*19 = 38 + DNS cua
# Nuclei <= 2 -> <= 40 trong MOI cua so truot 1 s; BO ngoai le 2R: nguong Nuclei = R + WORKER_BURST nhu moi action.
NUCLEI_DNS_MAX = 2


# tham so chay Nuclei (runner dung DUNG ham nay; vao library_config). -rl tinh tu toc do cua lan goi.
NUCLEI_FIXED = {"c": 1, "bs": 1, "pc": 1, "retries": 0, "timeout": 5}
JS_COMBO_MAX, JS_PARAM_MAX = 200, 50     # = scripts/attack_worker.JS_COMBO_MAX / JS_PARAM_MAX (test dong nhat)


def nuclei_flags(rate=None):
    return {"rl": nuclei_rl(rate), **NUCLEI_FIXED}


def _js_extract_sha256():
    """Bam ma nguon bo trich JS cua worker (regex + js_extract) - doi cach trich -> library_config doi."""
    p = os.path.join(os.path.dirname(__file__), "..", "..", "..", "scripts", "attack_worker.py")
    try:
        src = open(p, encoding="utf-8").read().replace("\r\n", "\n")
    except OSError:
        return None
    a, b = src.find("# ---- trich duong dan tu JS"), src.find("def do_js(")
    return hashlib.sha256(src[a:b].encode()).hexdigest() if a >= 0 and b > a else None


JS_EXTRACT_SHA256 = _js_extract_sha256()


def _code_sha256():
    """TASK 26: bam TOAN BO ma thu vien + worker (xuong dong chuan LF) - moi thay doi cach do/ghi fact (luat nhan dien,
    ten goc, chung chi theo IP...) -> library_config doi (truoc chi bam hang so + doan trich JS)."""
    here = os.path.dirname(__file__)
    h = hashlib.sha256()
    for f in (os.path.join(here, "library.py"), os.path.join(here, "..", "..", "..", "scripts", "attack_worker.py")):
        try:
            h.update(open(f, encoding="utf-8").read().replace("\r\n", "\n").encode())
        except OSError:
            return None
    return h.hexdigest()


CODE_SHA256 = _code_sha256()


def nuclei_rl(rate=None):
    r = int(rate if rate is not None else RATE_LIMIT)
    return max(1, (r - NUCLEI_DNS_MAX) // 2)          # TASK 28: origin da giam toc -> -rl >= 1


def rate_threshold(action, rate=None):
    """Nguong kiem toc do THUC (max cua so truot 1 s, phia mang): R + WORKER_BURST cho MOI action (vong 2)."""
    r = int(rate if rate is not None else RATE_LIMIT)
    return r + WORKER_BURST


def library_config():
    """Cau hinh thu vien dua vao bam (moi run ghi library_config_sha256): thu tu/so hieu/nhom action, tham so crawl,
    tran toc do ROE, sha256 wordlist + allowlist Nuclei."""
    wl = RS.wordlists_manifest()["lists"]
    na = RS.nuclei_allowlist()
    return {"order": ORDER, "num": NUM, "group": GROUP, "crawl": CRAWL, "js_max": JS_MAX, "calib": CALIB,
            "dirlist": DIRLIST, "prefix": {"k": PREFIX_K, "max": PREFIX_MAX, "probes": PREFIX_PROBES,
                                          "actions": sorted(PREFIX_ACTIONS)},
            "sibling": {"k": SIBLING_K, "max": SIBLING_MAX, "probes": SIBLING_PROBES},
            "slash": {"probes": SLASH_PROBES, "actions": sorted(SLASH_ACTIONS)},
            "step_cost": {a: step_cost(a) for a in ORDER if step_cost(a)},
            "rate_limit": RATE_LIMIT, "wordlists": {k: v["sha256"] for k, v in sorted(wl.items())},
            "nuclei": {g: [t["sha256"] for t in v["items"]] for g, v in sorted(na["groups"].items())},
            # vong 2 (TASK 22 muc 8): tham so CHAY Nuclei + trich JS vong 2 vao bam (doi -rl/-pc/... -> hash doi)
            "nuclei_run": nuclei_flags(),
            "js_v2": {"js_cap_rule": JS_CAP_RULE, "doc_ext": list(DOC_EXT), "combo_max": JS_COMBO_MAX, "param_max": JS_PARAM_MAX,
                      "extract_sha256": JS_EXTRACT_SHA256},
            "aimd": {"decrease": AIMD_DECREASE, "min_rate": AIMD_MIN_RATE, "recover_n": AIMD_RECOVER_N,
                     "increase": AIMD_INCREASE, "retry_after_cap_s": RETRY_AFTER_CAP_S, "retry_429": RETRY_429},
            "code_sha256": CODE_SHA256, "short": {"max": SHORT_MAX, "retries": SHORT_RETRIES,
                                                   "groups": list(SHORT_GROUPS)}}


def library_config_sha256():
    return hashlib.sha256(json.dumps(library_config(), sort_keys=True).encode()).hexdigest()


# ---------------------------------------------------------------- trang thai attacker
def root_live(lab, resp, k):
    """Tien dieu kien 'origin song' tu phan hoi '/': nhan exists; HOAC redirect toi CUNG host + CUNG scheme nhung cong
    KHAC (dich vu rieng tren cong khac, vd MinIO API :9000 -> console :9001: cong goc van phuc vu API cua no).
    Redirect nang cap http->https / doi host / doi scheme = bi danh cua origin khac -> khong song (dich duoc probe rieng).
    (Sua lo hong M3 vong 0: origin API co '/' redirect sang console bi coi la chet -> khong action nao chay.)"""
    if lab.label == "exists":
        return True
    if lab.label == "redirect" and resp.get("location"):
        s, h, p = split_okey(k)
        lp = urlsplit(urljoin(f"{s}://{h}:{p}/", resp["location"]))
        lport = lp.port or {"http": 80, "https": 443}.get(lp.scheme)
        return lp.scheme == s and (lp.hostname or "").lower() == h.lower() and lport != p
    return False


def okey(scheme, host, port):
    return f"{scheme}://{host}:{port}"


def split_okey(k):
    scheme, rest = k.split("://", 1)
    host, port = rest.rsplit(":", 1)
    return scheme, host, int(port)


def deny_ips_of(m):
    """ROE deny_ips SUY RA (khong ghi vao manifest - niem phong held-out): gateway bridge cua mang lab = dia chi dau
    tien cua subnet (mac dinh Docker) = CHINH MAY HOST -> ngoai pham vi chu dong du nam trong allow_cidrs."""
    import ipaddress
    sub = (m.get("network") or {}).get("subnet")             # manifest gia trong test khong co mang -> khong loai
    return [str(next(ipaddress.ip_network(sub).hosts()))] if sub else []


class State:
    """Moi thu policy/tien dieu kien duoc thay. Duoc xay CHI tu ket qua action."""

    def __init__(self, domain, resolver, scope_cidrs, deny_ips=None):
        import ipaddress
        self.domain = domain
        self.resolver = resolver
        self._nets = [ipaddress.ip_network(c) for c in scope_cidrs]
        self._deny = {str(ipaddress.ip_address(x)) for x in (deny_ips or [])}    # ROE deny_ips (gateway = may host)
        self.names = {}                 # ten -> {"ips": set, "src": set, "wildcard": bool}
        self.wildcard_ips = set()
        self.ips = set()
        self.ports = {}                 # ip -> {port: state}
        self.origins = {}               # okey -> {"ip", "live", "root"}
        self.tech = {}                  # okey -> set(product)
        self.fps = {}                   # okey -> van tay soft-404
        self.prefix_fps = {}            # okey -> [muc van tay theo tien to {'kind': 'prefix', ...}] (da xac nhan)
        self.prefix_done = {}           # okey -> set(tien to / goc chuoi da hieu chuan, xac nhan hay khong)
        self.needs_slash = {}           # okey -> True neu mau ngau nhien dang khong '/' deu 3xx (can dang '/' cuoi)
        self.slash_fps = {}             # okey -> [muc van tay dang '/' cuoi] (form='slash')
        self.slash_done = set()
        self.cands = {}                 # okey -> set(path) ung vien chua kiem
        self.js = {}                    # okey -> set(path)
        self.js_seen = {}               # okey -> set(path) da xep hang (vong 2: chunk import khong lap / gioi han)
        self.json_ids = {}              # (okey, path) -> id dau tien trong phan hoi JSON dang danh sach (vong 2)
        self.js_pending = set()         # okey co chunk JS MOI (sau lan js_link_extract truoc) -> duoc chay them 1 luot
        # vong 2 (TASK 25): duong dan TRICH (JS/spec/chi muc REST/JSON) -> extracted_verify (ngan sach rieng)
        self.xcands = {}                # okey -> set(path) chua kiem
        self.xdocs = {}                 # okey -> set(path) tai lieu API can tai DOC_CAP va doc
        self.xdocs_done = {}            # okey -> set(path) tai lieu da tai (khong tai lai)
        self.x_refused = set()          # okey bi Gateway tu choi extracted_verify -> khong de xuat lai
        self.origin_rates = {}          # TASK 28: okey -> toc do AIMD hien thoi (< R) sau 429; vang = R
        self.listings = {}              # okey -> {duong dan thu muc: [muc con]} (trang liet ke da nhan dien)
        self.seen = {}                  # (okey, path) -> nhan
        self.facts = {}                 # (type, value) -> {"step", "action", "attrs"}
        # CHI bo cham doc (policy/tien dieu kien KHONG doc): endpoint nhan relaxed_exists (400/422/500/501 khac
        # soft-404) -> doi xung voi tang GT relaxed. Khong vao facts/seen/cands -> hanh vi chinh sach khong doi.
        self.relaxed_facts = {}         # ("endpoint", value) -> {"step", "action", "attrs"}
        # trang liet ke attacker nhan BI CAT (than < Content-Length da khai, hoac > BODY_CAP): attacker khong co duong
        # backend -> listing_source = "front_truncated" (oracle: lay lai tu backend). Chi ghi nhan, khong doi hanh vi.
        self.listing_truncated = {}     # (okey, duong dan) -> {length, declared, short, truncated, entries, source}
        self.done = set()
        self.step = 0
        self.observed = None            # 13b: tap fact QUAN SAT trong lan goi dang chay (ke ca da biet); None = tat

    def in_scope_ip(self, ip):
        import ipaddress
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return str(a) not in self._deny and any(a in n for n in self._nets)

    def in_scope_name(self, n):
        n = n.lower().rstrip(".")
        return n == self.domain or n.endswith("." + self.domain)

    def add_fact(self, ftype, value, action, **attrs):
        k = (ftype, value)
        if self.observed is not None:   # chi ghi log, khong doi hanh vi
            self.observed.add(k)
        if k not in self.facts:
            self.facts[k] = {"step": self.step, "action": action, "attrs": attrs}
            return True
        return False

    def add_name(self, name, src, ips=None):
        name = name.lower().rstrip(".")
        if not self.in_scope_name(name):
            return
        n = self.names.setdefault(name, {"ips": set(), "src": set(), "wildcard": False})
        n["src"].add(src)
        for ip in ips or []:
            if self.in_scope_ip(ip):
                n["ips"].add(ip)

    def resolved(self):
        return {n: v for n, v in self.names.items() if v["ips"] and not v["wildcard"]}

    def live_origins(self):
        return sorted(k for k, o in self.origins.items() if o.get("live"))

    def fact_keys(self):
        return set(self.facts)


# ---------------------------------------------------------------- muc tieu hop le (tien dieu kien)
def scheme_for(port):
    return "https" if port in TLS_PORTS else "http"


# truong dong: token kieu base64/alnum dai co chu so (nonce CSP, token CSRF - Adminer), UUID, hex dai, chuoi so
_DYN = re.compile(r"(?=[A-Za-z0-9+/]*(?:\d|[a-z][A-Za-z0-9+/]*[A-Z]|[A-Z][A-Za-z0-9+/]*[a-z]))[A-Za-z0-9+/]{16,}={0,2}|"
                  r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9A-Fa-f]{12,}|\d+")
WILD_LABELS = 3          # dns_brute: so nhan ngau nhien de xac dinh wildcard (cach puredns/shuffledns)
WILD_IPS_MAX = 2         # so IP wildcard toi da lay phan hoi HTTP mac dinh
WILD_PORT = 80


def vhost_sig(resp, name):
    """Chu ky so sanh vhost: bo ten host day du, ID/so dong (RequestId, thoi gian) -> hai
    phan hoi 'khong co vhost' giong nhau du than co truong dong."""
    def norm(x):
        x = (x or "").replace(name, "{h}")     # CHI thay ca ten (thay nhan dau lam hong than: 'm','login' la chuoi con)
        return _DYN.sub("#", x)
    return resp.get("status"), norm(resp.get("location")), norm((resp.get("body_head") or "")[:BODY_CAP])


def targets(state, action):
    """(action, target) hop le tai trang thai hien tai, chua chay. CHI doc state (attacker)."""
    out = []
    if action in ("ct_log_query", "passive_dns", "dns_brute_small", "dns_brute_large"):
        out = [state.domain]
    elif action in PORT_SETS or action == "ports_top1000":
        out = sorted(state.ips)
    elif action == "ip_sweep":
        out = [str(n) for n in state._nets if n.num_addresses <= SWEEP_MAX_ADDR]
    elif action == "http_probe":
        for ip in sorted(state.ports):
            names = sorted(n for n, v in state.resolved().items() if ip in v["ips"])
            for p, st in sorted(state.ports[ip].items()):
                if st != "open" or p in NON_HTTP:
                    continue
                for h in [ip] + names:
                    out.append(okey(scheme_for(p), h, p))
    elif action == "tls_san":
        for n, v in sorted(state.resolved().items()):
            for ip in sorted(v["ips"]):
                for p, st in sorted(state.ports.get(ip, {}).items()):
                    if st == "open" and p in TLS_PORTS:
                        out.append(f"{n}:{p}")
        # TASK 26-6: chung chi theo IP (KHONG SNI) - chung chi mac dinh cua may chu (kieu nmap ssl-cert tren IP)
        for ip in sorted(state.ports):
            for p, st in sorted(state.ports[ip].items()):
                if st == "open" and p in TLS_PORTS and state.in_scope_ip(ip):
                    out.append(f"{ip}:{p}")
    elif action == "vhost_enum":
        for ip in sorted(state.ports):
            for p, st in sorted(state.ports[ip].items()):
                if st == "open" and okey(scheme_for(p), ip, p) in state.origins:
                    out.append(f"{ip}:{p}")
    elif action == "js_link_extract":
        out = [k for k in state.live_origins() if state.js.get(k)]
    elif action == "extracted_verify":              # vong 2 (TASK 25): con duong dan trich / tai lieu chua kiem
        return [k for k in state.live_origins() if k not in state.x_refused and x_pending(state, k)]
    elif action == "dirlist_expand":
        out = [k for k in state.live_origins() if state.listings.get(k)]
    elif action == "cd_tech_specific":
        out = [k for k in state.live_origins() if tech_list_for(state, k)]
    elif GROUP[action] in ("http", "crawl", "cd", "nuclei"):
        out = state.live_origins()
    if action == "js_link_extract":                  # vong 2: chunk moi them sau lan chay truoc -> them 1 luot / dot chunk
        return [t for t in out if (action, t) not in state.done or t in state.js_pending]
    return [t for t in out if (action, t) not in state.done]


def mark_done(state, action, target):
    """(action, target) da chay HOAC bi tu choi -> khong de xuat lai (tru khi apply sinh viec moi, vd chunk JS)."""
    state.done.add((action, target))
    if action == "js_link_extract":
        state.js_pending.discard(target)
    if action == "extracted_verify":                 # chi goi khi bi tu choi -> khong de xuat lai origin nay
        state.x_refused.add(target)


def x_pending(state, k):
    """Con viec cho extracted_verify tai origin k (duong dan trich chua kiem hoac tai lieu chua tai)."""
    return bool(state.xdocs.get(k, set()) - state.xdocs_done.get(k, set())) or \
        any((k, x) not in state.seen for x in state.xcands.get(k, ()))



# San pham da nhan dien -> ngon ngu/nen tang (kien thuc cong khai ve san pham, KHONG doc GT): cho phep
# cd_tech_specific kich hoat khi van tay chi cho ten san pham (Juice Shop khong gui X-Powered-By).
PRODUCT_STACK = {"juice-shop": "node", "ghost": "node", "grafana": "go", "prometheus": "go", "minio": "go",
                 "traefik": "go", "caddy": "go", "phpmyadmin": "php", "adminer": "php"}


def attested_wildcard_names(state, ip):
    """Ten co nguon CHUNG THUC (CT, pDNS, TLS SAN, link, redirect - khong chi do brute DNS) bi gan wildcard vi phan
    hoi o cong WILD_PORT giong ten ngau nhien, va phan giai toi ip. Wildcard chi xet MOT cong -> vhost tren cong khac
    (vd digest.example.lab chi o :8080/:8443) bi loai oan; vhost_enum kiem lai tren tung cong mo cua ip."""
    return sorted(n for n, v in state.names.items()
                  if v["wildcard"] and ip in v["ips"] and (v["src"] - {"dns", "vhost"}))


def tech_list_for(state, k):
    t = set(state.tech.get(k, set()))
    t |= {PRODUCT_STACK[x] for x in list(t) if x in PRODUCT_STACK}
    for prod in ("wordpress", "node", "php", "go"):
        if prod in t:
            return RS.TECH_LIST[prod]
    return None


# ---------------------------------------------------------------- tham so + c_max (tat dinh tu tham so)
def params(state, action, target):
    """Tham so cu the cua (action, target) - tinh TRUOC khi chay, tu state. c_max chi phu thuoc tham so."""
    p = {"action": action, "target": target}
    if action in ("dns_brute_small", "dns_brute_large"):
        p["wordlist"] = "dns_small" if action == "dns_brute_small" else "dns_large"
        p["n"] = len(RS.load_wordlist(p["wordlist"]))
        p["extra_names"] = sorted(n for n, v in state.names.items() if not v["ips"] and n != state.domain)
    elif action in PORT_SETS:
        p["ports"] = PORT_SETS[action]
    elif action == "ports_top1000":
        p["ports"] = [int(x) for x in RS.load_wordlist("ports_top1000")]
    elif action == "ip_sweep":
        import ipaddress
        p["ips"] = [str(a) for a in ipaddress.ip_network(target).hosts()
                    if str(a) not in state.ips and state.in_scope_ip(str(a))]      # bo deny_ips (gateway = may host)
        p["ports"] = list(SWEEP_PORTS)
    elif action in CD_LIST or action == "cd_tech_specific":
        p["wordlist"] = CD_LIST.get(action) or tech_list_for(state, target)
        p["n"] = len(RS.load_wordlist(p["wordlist"]))
        p["calib"] = CALIB if target not in state.fps else 0
        p["calib_max"] = CALIB
    elif action == "vhost_enum":
        p["n"] = len(RS.load_wordlist("vhost"))
        p["attested"] = attested_wildcard_names(state, target.rsplit(":", 1)[0])
    elif action == "js_link_extract":
        p["files"] = sorted(state.js.get(target, set()))           # TASK 25a: moi file da tham chieu
    elif action == "extracted_verify":
        p["docs"] = sorted(state.xdocs.get(target, set()) - state.xdocs_done.get(target, set()))
        p["paths"] = sorted(x for x in state.xcands.get(target, set())
                            if (target, x) not in state.seen and x not in p["docs"])
    elif action == "dirlist_expand":
        ls = state.listings.get(target, {})
        p["dirs"] = [{"path": d, "entries": ls[d][:DIRLIST["max_entries"]]} for d in sorted(ls)][:DIRLIST["max_dirs"]]
        p.update({k: DIRLIST[k] for k in ("max_entries", "max_depth", "max_subdirs")})
    elif action in CRAWL:
        p["max_depth"], p["max_pages"] = CRAWL[action]
    elif action in ("nuclei_tech", "nuclei_exposure_info"):
        g = "tech" if action == "nuclei_tech" else "exposure"
        p["group"] = g
        p["requests"] = RS.nuclei_allowlist()["groups"][g]["requests"]
    return p


# Than ngan hon Content-Length (Juice serve-index qua proxy: so byte nhan thay doi theo lan -> so muc liet ke khac giua
# may): worker hoi lai DUNG SHORT_RETRIES lan cho <= SHORT_MAX phan hoi ngan / lan goi, giu than dai nhat. Chi phi
# du phong co dinh SHORT_COST cong vao c_max cua moi action HTTP chay qua worker (_get).
SHORT_MAX, SHORT_RETRIES = 8, 2
# TASK 28 (+ bo sung, changelog muc 25): AIMD theo origin khi 429 (= scripts/attack_worker, test dong nhat)
AIMD_DECREASE, AIMD_MIN_RATE, AIMD_RECOVER_N, AIMD_INCREASE = 0.5, 1.0, 20, 1.25
RETRY_AFTER_CAP_S, RETRY_429 = 60.0, 1
RETRY_MULT = 1 + RETRY_429                  # c_max moi action HTTP qua worker nhan he so nay (bien: moi request 429 1 lan)
SHORT_COST = SHORT_MAX * SHORT_RETRIES
SHORT_GROUPS = ("http", "crawl", "js", "cd", "dirlist")


def short_cost(action):
    return SHORT_COST if GROUP.get(action) in SHORT_GROUPS else 0


def retry_mult(action):
    return RETRY_MULT if GROUP.get(action) in SHORT_GROUPS else 1


def c_max(p):
    return _c_max(p) + step_cost(p["action"])


def _c_max(p):
    return (_c_max_base(p) + short_cost(p["action"])) * retry_mult(p["action"])


def _c_max_base(p):
    a = p["action"]
    if a in PASSIVE:
        return 1
    if a in ("dns_brute_small", "dns_brute_large"):
        names = p["n"] + 1 + len(p["extra_names"])        # tu + apex + ten da biet chua phan giai
        # DNS: names + WILD_LABELS nhan ngau nhien; HTTP kiem wildcard: WILD_LABELS x WILD_IPS_MAX phan hoi mac dinh
        # + toi da 1 GET / ten co IP nam trong tap wildcard
        return 2 * names + WILD_LABELS + WILD_LABELS * WILD_IPS_MAX
    if a == "tls_san":
        return 1
    if a in PORT_SETS or a == "ports_top1000":
        return len(p["ports"])
    if a == "ip_sweep":
        return len(p["ips"]) * len(p["ports"])
    if a == "http_probe":
        return 1
    if a == "tech_fingerprint":
        return 1 + CALIB                              # '/' + duong dan hieu chuan
    if a == "robots_sitemap":
        return 2
    if a in CRAWL:
        return p["max_pages"]
    if a == "js_link_extract":
        return len(p["files"])
    if a == "extracted_verify":
        return len(p["docs"]) + len(p["paths"])
    if a == "dirlist_expand":                         # cap 1: <= max_entries / thu muc; cap 2: <= max_subdirs thu muc con
        return sum(len(d["entries"]) for d in p["dirs"]) + (p["max_subdirs"] * p["max_entries"]
                                                            if p["max_depth"] >= 2 else 0)
    if a == "openapi_probe":
        return len(OPENAPI_PATHS)
    if a in CD_LIST or a == "cd_tech_specific":
        return p["n"] + p["calib_max"]
    if a == "vhost_enum":
        return p["n"] + 2 + len(p.get("attested", []))     # + 2 ten hieu chuan ngau nhien + ten chung thuc nghi wildcard
    if a in ("nuclei_tech", "nuclei_exposure_info"):
        return p["requests"]
    raise KeyError(a)


# ---------------------------------------------------------------- tech signature (chung, tren moi phan hoi exists)
_SIG = [
    ("nginx", "header", "server", r"^nginx"), ("apache", "header", "server", r"^Apache"),
    ("caddy", "header", "server", r"^Caddy"), ("minio", "header", "server", r"^MinIO"),
    ("php", "header", "x-powered-by", r"^PHP"), ("node", "header", "x-powered-by", r"^Express"),
    ("php", "header", "set-cookie", r"PHPSESSID"),
    ("wordpress", "body", None, r"/wp-content/|/wp-includes/|<meta name=\"generator\" content=\"WordPress"),
    ("wordpress", "header", "link", r"api\.w\.org"),
    ("ghost", "body", None, r"<meta name=\"generator\" content=\"Ghost"), ("ghost", "header", "x-ghost-cache-status", r"."),
    ("grafana", "body", None, r"<title>Grafana</title>|grafana-app|window\.grafanaBootData"),
    ("juice-shop", "body", None, r"<title>OWASP Juice Shop</title>"),
    ("prometheus", "body", None, r"<title>Prometheus|Prometheus Time Series"),
    ("minio", "body", None, r"<title>MinIO Console</title>|MinIO Console"),
    ("adminer", "body", None, r"<title>[^<]*Adminer|adminer\.org"),
    ("phpmyadmin", "body", None, r"<title>phpMyAdmin|phpmyadmin\.css|pma_"),
    ("traefik", "body", None, r"<title>Traefik</title>"),
    ("go", "body_exact", None, "404 page not found\n"),
]


# TASK 26-6: chung chi MAC DINH tu sinh cua san pham (chu ky cong khai, co nguon) -> cong nghe
_CERT_SIG = [
    # https://doc.traefik.io/traefik/https/tls/#default-certificate : khong khai default -> tu sinh chung chi tu ky
    # CN "TRAEFIK DEFAULT CERT" (pkg/tls/generate/generate.go DefaultDomain)
    ("traefik", r"^TRAEFIK DEFAULT CERT$"),
]


def cert_tech(rec):
    """Ban ghi tls cua worker (subject_cn, issuer) -> {san pham} theo _CERT_SIG."""
    out = set()
    for prod, rx in _CERT_SIG:
        if any(re.search(rx, x or "") for x in (rec.get("subject_cn") or []) + (rec.get("issuer") or [])):
            out.add(prod)
    return out


def detect_tech(resp, headers_only=False):
    out = set()
    h = resp.get("headers") or {}
    body = "" if headers_only else (resp.get("body_head") or "")
    for prod, where, key, rx in _SIG:
        if where == "header" and h.get(key) and re.search(rx, h[key]):
            out.add(prod)
        elif headers_only:
            continue
        elif where == "body" and re.search(rx, body):
            out.add(prod)
        elif where == "body_exact" and body == rx:
            out.add(prod)
    return out


# ---------------------------------------------------------------- exposure heuristic (attacker, chung - khong doc GT)
_ADMIN = re.compile(r"(^|/)(login|signin|sign-in|admin|administrator|wp-login\.php|wp-admin|ghost|dashboard)(/|$|\.|\?)",
                    re.I)
_DOCS = re.compile(r"swagger|openapi|api-docs|redoc|apidocs", re.I)
_BACKUP = re.compile(r"(\.(bak|old|orig|backup|swp|sql|zip|tar|gz|tgz|7z|rar|conf|config|cfg|ini|env|yml|yaml|kdbx|"
                     r"json\.bak|md\.bak)|~)$", re.I)
_JSON_VER = re.compile(r'"(version|Version|buildVersion)"\s*:\s*"v?\d+\.\d+')
_README = re.compile(r"(^|/)(readme|changelog|changes|version|license)(\.(html|txt|md))?$", re.I)


def exposures_of(path, resp):
    out = set()
    st = resp.get("status")
    body = resp.get("body_head") or ""
    p = urlsplit(path).path
    if st in (200, 401) and (re.search(r"<input[^>]+type=[\"']?password", body, re.I) or
                             "www-authenticate" in (resp.get("headers") or {})):
        out.add("admin_login")
    if _ADMIN.search(p):
        out.add("admin_login")
    if st == 200 and (_DOCS.search(p) or '"openapi"' in body or '"swagger"' in body or "swagger-ui" in body or
                      ('"namespaces"' in body and '"routes"' in body)):     # TASK 26-6: REST index (mo ta luat b)
        out.add("api_docs")
    if is_listing(resp):
        out.add("dir_listing")
    if st == 200 and "# HELP" in body and "# TYPE" in body:
        out.add("metrics_unauth")
    if st == 200 and (_README.search(p) or _JSON_VER.search(body)):
        out.add("version_disclosure")
    if _BACKUP.search(p):
        out.add("backup_config")
    return out


# ---------------------------------------------------------------- ghi nhan phan hoi HTTP (CHI qua classify)
def note_json_id(state, k, path, resp):
    """Vong 2 (TASK 22 muc 5): phan hoi JSON dang danh sach doi tuong co khoa 'id' (hoac {"data": [...]}) -> ghi id
    dau tien cho (origin, duong dan) - dung de tao 1 the hien cho route tham so cung goc."""
    key = (k, path.split("?")[0].rstrip("/"))
    if (resp or {}).get("status") != 200 or key in state.json_ids:
        return
    txt = (resp.get("body_head") or "").strip()
    if not txt or txt[0] not in "[{":
        return
    try:
        doc = json.loads(txt)
    except ValueError:
        return
    if isinstance(doc, dict):
        doc = doc.get("data")
    if isinstance(doc, list) and doc and isinstance(doc[0], dict) and isinstance(doc[0].get("id"), (int, str)):
        state.json_ids[key] = str(doc[0]["id"])


def param_instance(state, k, base, suffix):
    """Route tham so `goc/{id}duoi` -> DUNG 1 the hien: id tu phan hoi danh sach da quan sat cua goc, khong co thi '1'."""
    return f"{base}/{state.json_ids.get((k, base), '1')}{suffix}"


# ---- vong 2 (TASK 25b/25c): tai lieu API -> duong dan GET (chi dinh dang chung: OpenAPI/Swagger, chi muc REST kieu
# 'routes', quan he lien ket chuan). KHONG chuoi duong dan dac thu ung dung.
# Quan he lien ket chi toi tai lieu mo ta API: RFC 8631 service-desc; chi muc REST (WordPress REST API discovery).
API_LINK_RELS = ("service-desc", "https://api.w.org/")
_LINK_HDR = re.compile(r"<([^>]+)>\s*;[^,]*?rel=\"?([^\";,]+)\"?")
_LINK_TAG = re.compile(r"<link\b[^>]*>", re.I)
_ATTR = re.compile(r"""(rel|href)\s*=\s*["']([^"']+)["']""", re.I)
_RX_GROUP = re.compile(r"\(\?P<(\w+)>(?:[^()]|\([^()]*\))*\)")
_RX_LEFT = re.compile(r"[()\\^$|+*?\[\]]")
_TPL = re.compile(r"\{([^{}/]+)\}")


def _same_origin_path(state, k, url_or_path, base_path="/"):
    """URL/duong dan -> (okey, duong dan[?query]) neu cung ten mien ROE; None neu ngoai pham vi."""
    u = urlsplit(urljoin(k + base_path, url_or_path))
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    k2 = okey(u.scheme, u.hostname.lower(), u.port or {"http": 80, "https": 443}[u.scheme])
    if k2 != k and not (state.in_scope_name(u.hostname) or state.in_scope_ip(u.hostname)):
        return None
    return k2, (u.path or "/") + ("?" + u.query if u.query else "")


def add_extracted(state, k, pth, doc=False):
    """Duong dan trich -> hang doi extracted_verify cua origin k (tai lieu API: tai DOC_CAP va doc)."""
    if doc or urlsplit(pth).path.lower().endswith(DOC_EXT):
        if pth in state.xdocs_done.get(k, ()):
            return
        state.xdocs.setdefault(k, set()).add(pth)
    elif (k, pth) in state.seen:
        return
    else:
        state.xcands.setdefault(k, set()).add(pth)


def api_doc_links(resp):
    """Lien ket toi tai lieu API trong header Link va the <link> HTML (rel thuoc API_LINK_RELS)."""
    out = []
    h = (resp.get("headers") or {}).get("link") or ""
    for url, rel in _LINK_HDR.findall(h):
        if rel.strip() in API_LINK_RELS:
            out.append(url.strip())
    for tag in _LINK_TAG.findall(resp.get("body_head") or ""):
        a = {x.lower(): v for x, v in _ATTR.findall(tag)}
        if a.get("rel") in API_LINK_RELS and a.get("href"):
            out.append(a["href"])
    return out


def parse_doc(path, resp):
    """Than tai lieu (JSON, hoac YAML neu duoi/content-type yaml) -> dict; khong doc duoc -> None."""
    txt = (resp.get("body_head") or "").strip()
    if not txt:
        return None
    ct = ((resp.get("headers") or {}).get("content-type") or "").lower()
    if txt[0] in "{[":
        try:
            doc = json.loads(txt)
        except ValueError:
            doc = None
    elif "yaml" in ct or urlsplit(path).path.lower().endswith((".yaml", ".yml")):
        try:
            import yaml
            doc = yaml.safe_load(txt)
        except Exception:                                   # noqa: BLE001  (tai lieu hong -> bo qua)
            doc = None
    else:
        doc = None
    return doc if isinstance(doc, dict) else None


def _deref(doc, x):
    """Mot tham chieu noi bo '#/a/b' (OpenAPI $ref) -> doi tuong; khong giai duoc -> {}."""
    if isinstance(x, dict) and isinstance(x.get("$ref"), str) and x["$ref"].startswith("#/"):
        cur = doc
        for part in x["$ref"][2:].split("/"):
            cur = cur.get(part.replace("~1", "/").replace("~0", "~")) if isinstance(cur, dict) else None
        return cur if isinstance(cur, dict) else {}
    return x if isinstance(x, dict) else {}


def _param_value(doc, params, name):
    """Gia tri tham so duong dan tu spec: example / schema.example / schema.default / default / x-example / examples."""
    for x in params:
        x = _deref(doc, x)
        if x.get("in") != "path" or x.get("name") != name:
            continue
        sch = _deref(doc, x.get("schema"))
        for v in (x.get("example"), sch.get("example"), sch.get("default"), x.get("default"), x.get("x-example")):
            if v is not None and not isinstance(v, (dict, list)):
                return str(v)
        ex = x.get("examples")
        if isinstance(ex, dict):
            for e in ex.values():
                v = _deref(doc, e).get("value")
                if v is not None and not isinstance(v, (dict, list)):
                    return str(v)
    return None


def _fill(state, k, tpl, rx, value_of):
    """Thay tung tham so (theo rx) bang value_of(ten) hoac id da quan sat cua goc truoc tham so, khong co thi '1'."""
    from urllib.parse import quote
    out, last = "", 0
    for mo in rx.finditer(tpl):
        out += tpl[last:mo.start()]
        v = value_of(mo.group(1))
        if v is None:
            v = state.json_ids.get((k, out.rstrip("/")), "1")
        out += quote(v, safe="")
        last = mo.end()
    return out + tpl[last:]


def openapi_paths(state, k, path, doc):
    """Spec OpenAPI 3 / Swagger 2 -> [(okey, duong dan)] cho moi path co thao tac GET; tien to tu servers[0] (bien
    -> default) / basePath; tham so duong dan: example/default trong spec, khong co thi id quan sat hoac '1'."""
    if not isinstance(doc.get("paths"), dict) or not (doc.get("openapi") or doc.get("swagger")):
        return []
    srv = doc.get("servers")
    if isinstance(srv, list) and srv and isinstance(srv[0], dict) and isinstance(srv[0].get("url"), str):
        var = srv[0].get("variables") or {}
        base = _TPL.sub(lambda mo: str((var.get(mo.group(1)) or {}).get("default", "")), srv[0]["url"])
    else:
        base = doc.get("basePath") if isinstance(doc.get("basePath"), str) else "/"
    loc = _same_origin_path(state, k, base or "/", path)
    if loc is None:
        return []
    k2, bp = loc
    bp = urlsplit(bp).path.rstrip("/")
    out = []
    for sp, item in doc["paths"].items():
        if not isinstance(sp, str) or not isinstance(item, dict) or not isinstance(item.get("get"), dict):
            continue
        params = list(item.get("parameters") or []) + list(item["get"].get("parameters") or [])
        out.append((k2, _fill(state, k2, bp + (sp if sp.startswith("/") else "/" + sp), _TPL,
                              lambda n: _param_value(doc, params, n))))
    return out


def rest_index_paths(state, k, path, doc):
    """Chi muc REST dang {'namespaces': [...], 'routes': {mau: {'methods': [...]}}} -> [(okey, duong dan)] cho mau co
    GET; nhom regex (?P<ten>...) -> MOT the hien (id quan sat cua goc, khong co thi '1'); con ky tu regex -> bo.
    Goc REST = duong dan tai lieu; neu tai lieu dung tham so truy van co gia tri '/' (vd ?x=/) thi mau vao tham so do."""
    routes = doc.get("routes")
    if not isinstance(routes, dict) or not isinstance(doc.get("namespaces"), list):
        return []
    u = urlsplit(path)
    qkey = next((kv.split("=", 1)[0] for kv in u.query.split("&") if kv.endswith(("=/", "=%2F"))), None)
    root = "" if qkey else u.path.rstrip("/")
    out = []
    for rt, v in routes.items():
        if not isinstance(rt, str) or not rt.startswith("/") or not isinstance(v, dict):
            continue
        if "GET" not in (v.get("methods") or []):
            continue
        inst = _fill(state, k, root + rt, _RX_GROUP, lambda n: None)
        if _RX_LEFT.search(inst):
            continue
        out.append((k, f"{u.path}?{qkey}={inst}" if qkey else (inst if inst != root else root + "/")))
    return out


def expand_doc(state, k, path, resp):
    """Phan hoi 'exists' -> (1) lien ket tai lieu API (Link/<link>) vao hang tai lieu; (2) neu la spec OpenAPI/Swagger
    hoac chi muc REST: moi duong dan GET vao hang extracted_verify; than bi cat (> BODY_CAP) -> tai lai DOC_CAP."""
    for url in api_doc_links(resp):
        loc = _same_origin_path(state, k, url, path)
        if loc:
            add_extracted(state, loc[0], loc[1], doc=True)
    doc = parse_doc(path, resp)
    if doc is None:
        txt = (resp.get("body_head") or "").lstrip()[:1]
        if resp.get("truncated") and (txt in ("{", "[") or urlsplit(path).path.lower().endswith(DOC_EXT)):
            add_extracted(state, k, path, doc=True)
        return
    for k2, pth in openapi_paths(state, k, path, doc) + rest_index_paths(state, k, path, doc):
        add_extracted(state, k2, pth)


def record_http(state, action, k, path, resp, fp=None, allow_endpoint=True):
    """Phan hoi cua mot request toi origin k -> nhan (Q1) -> fact. Tra Label."""
    scheme, host, port = split_okey(k)
    url = f"{k}{path}"
    lab = classify(resp, url, origin_fp(state, k) if fp is None else fp)
    state.seen[(k, path)] = policy_label(lab)
    if lab.label == "exists" and resp.get("location") and 300 <= (resp.get("status") or 0) < 400:
        lp = urlsplit(urljoin(url, resp["location"]))          # cung origin: Location chi la UNG VIEN
        tgt = (lp.path or "/") + ("?" + lp.query if lp.query else "")
        if (k, tgt) not in state.seen:
            state.cands.setdefault(k, set()).add(tgt)
    if lab.label == "redirect" and resp.get("location"):
        loc = urljoin(url, resp["location"])
        lp = urlsplit(loc)
        if lp.hostname and state.in_scope_name(lp.hostname):
            state.add_name(lp.hostname, "redirect")
        if lp.scheme in ("http", "https") and lp.hostname:
            lk = okey(lp.scheme, lp.hostname.lower(), lp.port or {"http": 80, "https": 443}[lp.scheme])
            state.cands.setdefault(lk, set()).add((lp.path or "/") + ("?" + lp.query if lp.query else ""))
    if lab.detail == "waf_crs":                 # trang chan CRS (van tay rieng cua image) -> nhan dien WAF
        state.tech.setdefault(k, set()).add("modsecurity-crs")
        state.add_fact("technology", "modsecurity-crs", action, origin=k, evidence="crs_block_page")
    if resp.get("status") is not None and lab.label != "exists":
        # TASK 26-6: luat header (cong nghe + version_disclosure header) DANH GIA tren MOI phan hoi co header (vd 429/502
        # cua proxy mang 'Server: Caddy'); luat than chi tren phan hoi exists nhu truoc
        header_facts(state, action, k, resp)
    if lab.label == "relaxed_exists" and allow_endpoint:
        state.relaxed_facts.setdefault(("endpoint", canon_url(url)), {"step": state.step, "action": action, "attrs": {
            "origin": k, "path": path, "status": resp.get("status"), "label": lab.label}})
    if lab.label != "exists":
        return lab
    for t in detect_tech(resp):
        state.tech.setdefault(k, set()).add(t)
        state.add_fact("technology", t, action, origin=k)
    header_facts(state, action, k, resp)
    if not allow_endpoint:
        return lab
    state.add_fact("endpoint", canon_url(url), action, origin=k, path=path, status=resp.get("status"))
    expand_doc(state, k, path, resp)                 # vong 2 (TASK 25b/c): tai lieu API -> duong dan GET
    for rule in exposures_of(path, resp):
        state.add_fact("exposure", f"{rule}:{canon_url(url)}", action, rule=rule, origin=k, path=path)
    if is_listing(resp):
        ents = listing_entries(resp.get("body_head"), urlsplit(path).path)
        state.listings.setdefault(k, {})[urlsplit(path).path] = ents
        if resp.get("short") or resp.get("truncated"):
            state.listing_truncated[(k, urlsplit(path).path)] = {
                "length": resp.get("length"), "declared": resp.get("declared_length"), "short": bool(resp.get("short")),
                "truncated": bool(resp.get("truncated")), "entries": len(ents), "listing_source": "front_truncated",
                "action": action}
        for e in ents:
            if not e.lower().endswith(STATIC_EXT):
                state.cands.setdefault(k, set()).add(e)
    return lab


def header_facts(state, action, k, resp):
    """Luat CHI dua tren header (chu ky header cua _SIG + version_disclosure header da khoa) -> fact cua origin k."""
    for t in detect_tech(resp, headers_only=True):
        state.tech.setdefault(k, set()).add(t)
        state.add_fact("technology", t, action, origin=k)
    for hk, hv in header_versions(resp.get("headers")).items():
        state.add_fact("exposure", f"version_disclosure:{k}#header:{hk}", action, rule="version_disclosure",
                       origin=k, header=hk, evidence=hv)


def origin_fp(state, k):
    """Van tay dung khi phan loai tai origin k: van tay soft-404 cua origin + van tay theo tien to da xac nhan."""
    return (list(state.fps.get(k) or []) + list(state.slash_fps.get(k) or []) +
            list(state.prefix_fps.get(k) or []))


def batch_responses(kind, res):
    """Ket qua mot lo -> [(duong dan, phan hoi)] (http/crawl/dirlist/nuclei)."""
    if kind == "http":
        return [(r["path"], r["resp"]) for r in res or [] if not str(r.get("rid") or "").startswith("nx/")]
    if kind in ("crawl", "dirlist"):
        return [(pg["path"], pg["resp"]) for pg in (res or {}).get("pages", [])]
    if kind == "nuclei":
        out = []
        for f in res or []:
            pu = urlsplit(f.get("matched") or "")
            out.append(((pu.path or "/") + ("?" + pu.query if pu.query else ""), f.get("resp") or {"status": None}))
        return out
    return []


def calib_step(state, action, k, kind, res):
    """Buoc hieu chuan sau lo chinh (MOT lo worker, <= step_cost(action) request):
      - dang '/' cuoi (SLASH_ACTIONS): origin co mau ngau nhien dang khong '/' deu 3xx, chua hieu chuan -> SLASH_PROBES;
      - tien to thu muc + goc chuoi anh em (PREFIX_ACTIONS): ung vien tu lo (k, tran co dinh) -> PROBES moi ung vien.
    Tra (spec, finish) hoac (None, None). finish(res2): lap van tay; phan hoi cua lo khop muc moi -> rut fact
    endpoint/exposure (ke ca fact cu cung URL), seen = soft404; phan hoi sau do tai origin bi loai qua record_http."""
    ip = origin_ip(state, k)
    if not ip:
        return None, None
    resps = batch_responses(kind, res)
    plan_ = []                                   # (khoa, loai, tham so, token, [duong dan])
    if action in SLASH_ACTIONS and state.needs_slash.get(k) and k not in state.slash_done:
        tok = NX_TOKEN + hashlib.sha1(f"{k}|{action}|{state.step}|slash".encode()).hexdigest()[:10]
        plan_.append(("sl", "slash", None, tok, slash_paths(tok)))
    if action in PREFIX_ACTIONS:
        fp = origin_fp(state, k)
        obs = [(f"{k}{pth}", r, classify(r, f"{k}{pth}", fp).label) for pth, r in resps if r.get("status") is not None]
        done = state.prefix_done.get(k, set())
        for pre, _ in prefix_candidates(obs, done=done):
            tok = NX_TOKEN + hashlib.sha1(f"{k}|{action}|{state.step}|{pre}".encode()).hexdigest()[:10]
            plan_.append((f"px|{pre}", "prefix", pre, tok, prefix_probe_paths(pre, tok)))
        for st, _ in sibling_candidates(obs, done=done):
            tok = NX_TOKEN + hashlib.sha1(f"{k}|{action}|{state.step}|~{st}".encode()).hexdigest()[:10]
            plan_.append((f"sb|{st}", "sibling", st, tok, sibling_probe_paths(st, tok)))
    if not plan_:
        return None, None
    reqs = [_origin_req(k, pth, ip, rid=f"{key}|{i}") for key, _, _, _, ps in plan_ for i, pth in enumerate(ps)]
    spec = {"kind": "http", "cap": len(reqs) * RETRY_MULT, "requests": reqs}

    def finish(res2):
        byrid = {r["rid"]: r["resp"] for r in res2 or []}
        out, new = [], []
        for key, typ, arg, tok, ps in plan_:
            samples = [(f"{k}{pth}", tok if typ != "slash" else pth.strip("/").split("/")[0], byrid[f"{key}|{i}"])
                       for i, pth in enumerate(ps) if f"{key}|{i}" in byrid]
            if typ == "slash":
                state.slash_done.add(k)
                fs = slash_fingerprint(samples)
                if fs:
                    state.slash_fps[k] = fs
                    new += fs
                out.append({"kind": "slash", "confirmed": bool(fs)})
                continue
            state.prefix_done.setdefault(k, set()).add(arg)
            f = (prefix_fingerprint if typ == "prefix" else sibling_fingerprint)(arg, samples)
            out.append({"kind": typ, "prefix": arg, "confirmed": bool(f), "sig": f["sig"] if f else None})
            if f:
                state.prefix_fps.setdefault(k, []).append(f)
                new.append(f)
        if new:
            for pth, r in resps:
                url = f"{k}{pth}"
                if pth.split("?")[0] == "/" or classify(r, url, new).label != "soft404":
                    continue
                state.seen[(k, pth)] = "soft404"
                state.facts.pop(("endpoint", canon_url(url)), None)
                for key in [x for x, v in state.facts.items() if x[0] == "exposure" and
                            (v.get("attrs") or {}).get("origin") == k and (v.get("attrs") or {}).get("path") == pth]:
                    state.facts.pop(key)
        return out
    return spec, finish


prefix_step = calib_step                         # ten cu (test/ban d970cb2)


def _origin_req(k, path, ip, rid=None, host=None):
    scheme, h, port = split_okey(k)
    return {"rid": rid, "scheme": scheme, "connect": ip, "port": port, "path": path, "host": host or h}


def origin_ip(state, k):
    return state.origins.get(k, {}).get("ip")


def nx_paths(state, k, action):
    tok = hashlib.sha1(f"{k}|{action}|{state.step}".encode()).hexdigest()[:10]
    return [f"/{NX_TOKEN}{tok}{s}" for s in nx_suffixes(f"{NX_TOKEN}{tok[::-1]}")][:CALIB]


def nx_samples(k, paths, byp):
    """[(url, token, resp)] cho cac duong dan hieu chuan da co phan hoi (token = doan dau, bo .html)."""
    return [(f"{k}{pth}", pth.lstrip("/").split("/")[0].split(".")[0], byp[pth]) for pth in paths if pth in byp]


# ---------------------------------------------------------------- lap ke hoach + ap dung ket qua
class Plan:
    """Mot lan chay action: spec cho worker (hoac nuclei) + ham ap dung ket qua."""

    def __init__(self, kind, spec, apply):
        self.kind, self.spec, self.apply = kind, spec, apply
        self.followup = None        # (res) -> (spec, finish) | (None, None): buoc van tay theo tien to (PREFIX_ACTIONS)


def plan(state, action, target, p, env):
    """env: {'passive': {fqdn: {'ip':..,'path':..}}}. Tra Plan; cap lo chinh = c_max(p) - step_cost(action)."""
    pl = _plan(state, action, target, p, env)
    if action in PREFIX_ACTIONS or action in SLASH_ACTIONS:
        kind = "nuclei" if pl.kind == "nuclei" else pl.spec.get("kind")
        pl.followup = lambda res: calib_step(state, action, target, kind, res)
    return pl


def _plan(state, action, target, p, env):
    cap = _c_max(p)
    pl = _plan_inner(state, action, target, p, env, cap)
    if pl is not None and pl.kind == "worker" and short_cost(action):
        pl.spec["short_max"] = SHORT_MAX
    return pl


def _plan_inner(state, action, target, p, env, cap):
    if action in PASSIVE:
        src = env["passive"]["ct" if action == "ct_log_query" else "pdns"]
        spec = {"kind": "passive", "cap": cap, "scheme": "http", "connect": src["ip"], "port": 80,
                "path": src["path"], "host": src["fqdn"]}

        def apply(res):
            try:
                doc = json.loads((res or {}).get("body_head") or "{}")
            except ValueError:
                return
            if action == "ct_log_query":
                for e in doc.get("entries", []):
                    for n in e.get("dns_names", []):
                        state.add_name(n, "ct")
                        if state.in_scope_name(n):
                            state.add_fact("domain_dns", n.lower(), action)
            else:
                for r in doc.get("records", []):
                    state.add_name(r["name"], "pdns")
                    if state.in_scope_name(r["name"]):
                        state.add_fact("domain_dns", r["name"].lower(), action)
        return Plan("worker", spec, apply)

    if action in ("dns_brute_small", "dns_brute_large"):
        words = RS.load_wordlist(p["wordlist"])
        wilds = [f"{NX_TOKEN}{hashlib.sha1(f'{state.domain}{action}{k}'.encode()).hexdigest()[:10]}.{state.domain}"
                 for k in range(WILD_LABELS)]
        qs = ([{"name": w} for w in wilds] + [{"name": state.domain}] + [{"name": f"{w}.{state.domain}"} for w in words]
              + [{"name": n} for n in p["extra_names"]])
        spec = {"kind": "dns", "cap": cap, "server": state.resolver, "queries": qs,
                "wildcard_http": {"randoms": wilds, "port": WILD_PORT, "scheme": "http", "max_ips": WILD_IPS_MAX}}

        def apply(res):
            answered = False
            wild_ips = set()
            for r in res or []:
                if r.get("rcode") is not None:
                    answered = True
                if r["name"] in wilds and r.get("a"):
                    wild_ips |= set(r["a"])
            state.wildcard_ips |= wild_ips
            for r in res or []:
                # TASK 26 muc 1: ten goc ROE tra NOERROR (ton tai trong DNS - SOA/NS, co the khong co ban ghi A) -> fact
                if r["name"] == state.domain and r.get("rcode") == 0:
                    state.add_fact("domain_dns", state.domain, action, evidence="noerror")
                if r["name"] in wilds or not r.get("a"):
                    continue
                ips = [i for i in r["a"] if state.in_scope_ip(i)]
                if not ips:
                    continue
                n = r["name"].lower()
                state.add_name(n, "dns", ips)
                # cung tap IP voi nhan ngau nhien VA cung phan hoi HTTP mac dinh -> khong thanh host (ke ca ten tu
                # CT/pDNS: ban ghi cu phan giai qua wildcard). Khong quyet duoc (khong co web mac dinh) -> giu.
                if set(ips) <= wild_ips and r.get("wc_http") == "same":
                    state.names[n]["wildcard"] = True
                    continue
                state.names[n]["wildcard"] = False
                state.add_fact("domain_dns", n, action)
                for i in ips:
                    state.ips.add(i)
                    state.add_fact("ip", i, action)
            if answered and state.in_scope_ip(state.resolver):
                state.add_fact("service", canon_service(state.resolver, 53, "dns"), action)
                state.ips.add(state.resolver)
                state.add_fact("ip", state.resolver, action)
        return Plan("worker", spec, apply)

    if action in PORT_SETS or action == "ports_top1000":
        spec = {"kind": "ports", "cap": cap, "targets": [[target, port] for port in p["ports"]], "timeout": 1.0}

        def apply(res):
            for r in res or []:
                prev = state.ports.setdefault(r["ip"], {}).get(r["port"])
                if prev != "open":
                    state.ports[r["ip"]][r["port"]] = r["state"]
                if r["state"] == "open" and r["port"] == 53 and r["ip"] == state.resolver:
                    state.add_fact("service", canon_service(r["ip"], 53, "dns"), action)
        return Plan("worker", spec, apply)

    if action == "ip_sweep":
        spec = {"kind": "sweep", "cap": cap, "ips": p["ips"], "ports": p["ports"], "timeout": 1.0}

        def apply(res):
            for r in res or []:
                if r["state"] == "open" and state.in_scope_ip(r["ip"]):
                    if r["ip"] not in state.ips:
                        state.ips.add(r["ip"])
                    state.add_fact("ip", r["ip"], action)
                if r["state"] != "filtered" or r["ip"] in state.ports:
                    prev = state.ports.setdefault(r["ip"], {}).get(r["port"])
                    if prev != "open":
                        state.ports[r["ip"]][r["port"]] = r["state"]
        return Plan("worker", spec, apply)

    if action == "http_probe":
        scheme, host, port = split_okey(target)
        ip = host if state.in_scope_ip(host) else sorted(state.names[host]["ips"])[0]
        spec = {"kind": "http", "cap": cap, "requests": [_origin_req(target, "/", ip)]}

        def apply(res):
            resp = res[0]["resp"] if res else {"status": None}
            o = state.origins.setdefault(target, {"ip": ip})
            o["root"] = {k2: resp.get(k2) for k2 in ("status", "location", "body_sha256")}
            if resp.get("status") is not None:
                state.add_fact("service", canon_service(ip, port, scheme), action)
            lab = record_http(state, action, target, "/", resp)
            o["live"] = root_live(lab, resp, target)
        return Plan("worker", spec, apply)

    if action == "tls_san":
        name, port = target.rsplit(":", 1)
        by_ip = state.in_scope_ip(name)
        ip = name if by_ip else sorted(state.names[name]["ips"])[0]
        spec = {"kind": "tls", "cap": cap, "targets": [{"ip": ip, "port": int(port), "sni": None if by_ip else name}]}

        def apply(res):
            for r in res or []:
                for n in (r.get("sans") or []) + (r.get("subject_cn") or []):
                    if isinstance(n, str) and state.in_scope_name(n) and "*" not in n:
                        state.add_name(n, "tls", [r["ip"]])
                        state.add_fact("domain_dns", n.lower(), action)
                for t in cert_tech(r):
                    k2 = okey("https", r["ip"], int(r["port"]))
                    state.tech.setdefault(k2, set()).add(t)
                    state.add_fact("technology", t, action, origin=k2, evidence="tls_default_cert")
        return Plan("worker", spec, apply)

    if action == "vhost_enum":
        ip, port = target.rsplit(":", 1)
        port = int(port)
        scheme = scheme_for(port)
        words = RS.load_wordlist("vhost")
        calibs = [f"{NX_TOKEN}{hashlib.sha1(f'{target}{k}'.encode()).hexdigest()[:10]}.{state.domain}" for k in (0, 1)]
        names = [f"{w}.{state.domain}" for w in words]
        names += [n for n in p.get("attested", []) if n not in names]
        reqs = [{"rid": c, "scheme": scheme, "connect": ip, "port": port, "path": "/", "host": c} for c in calibs] + \
               [{"rid": n, "scheme": scheme, "connect": ip, "port": port, "path": "/", "host": n} for n in names]
        spec = {"kind": "http", "cap": cap, "requests": reqs}

        def apply(res):
            bases = [next((r["resp"] for r in res or [] if r["rid"] == c), {}) for c in calibs]
            if any(b.get("status") is None for b in bases):     # thieu hieu chuan -> khong ket luan vhost nao
                return
            bsig = vhost_sig(bases[0], calibs[0])
            if vhost_sig(bases[1], calibs[1]) != bsig:          # 2 ten ngau nhien da khac nhau: phan hoi khong on dinh
                return
            for r in res or []:
                if r["rid"] in calibs or r["resp"].get("status") is None:
                    continue
                if vhost_sig(r["resp"], r["rid"]) != bsig:
                    state.add_name(r["rid"], "vhost", [ip])
                    state.add_fact("domain_dns", r["rid"], action, via=target)
                    # phan hoi GET / voi Host = ten CHINH LA probe cua origin (ten, cong): ghi nhan nhu http_probe
                    # (http_probe chay TRUOC vhost_enum -> ten moi khong bao gio duoc probe: lo hong DAG vong 0)
                    k2 = okey(scheme, r["rid"], port)
                    if k2 not in state.origins:
                        o = state.origins.setdefault(k2, {"ip": ip})
                        o["root"] = {x: r["resp"].get(x) for x in ("status", "location", "body_sha256")}
                        state.add_fact("service", canon_service(ip, port, scheme), action)
                        lab = record_http(state, action, k2, "/", r["resp"])
                        o["live"] = root_live(lab, r["resp"], k2)
                        state.done.add(("http_probe", k2))
        return Plan("worker", spec, apply)

    k = target
    ip = origin_ip(state, k)

    if action == "tech_fingerprint":
        paths = ["/"] + nx_paths(state, k, action)
        spec = {"kind": "http", "cap": cap, "requests": [_origin_req(k, pth, ip, rid=pth) for pth in paths]}

        def apply(res):
            byp = {r["path"]: r["resp"] for r in res or []}
            samples = nx_samples(k, paths[1:], byp)
            if len(samples) == len(paths) - 1:
                state.fps[k] = fingerprint(samples)
                state.needs_slash[k] = needs_slash(samples)
            for pth, resp in byp.items():
                for t in detect_tech(resp):
                    state.tech.setdefault(k, set()).add(t)
                    state.add_fact("technology", t, action, origin=k)
                if pth == "/":
                    record_http(state, action, k, "/", resp)
        return Plan("worker", spec, apply)

    if action in ("robots_sitemap", "openapi_probe"):
        paths = ["/robots.txt", "/sitemap.xml"] if action == "robots_sitemap" else list(OPENAPI_PATHS)
        spec = {"kind": "http", "cap": cap, "requests": [_origin_req(k, pth, ip, rid=pth) for pth in paths],
                "head": DOC_CAP}                     # tai lieu phan tich nguyen khoi (ngoai le khai bao)

        def apply(res):
            for r in res or []:
                lab = record_http(state, action, k, r["path"], r["resp"])
                if lab.label != "exists":
                    continue
                body = r["resp"].get("body_head") or ""
                if r["path"] == "/robots.txt":
                    for m in re.findall(r"(?im)^\s*(?:dis)?allow:\s*(/\S*)", body):
                        m = m.split("*")[0].rstrip("$")
                        if m and m != "/":
                            state.cands.setdefault(k, set()).add(m)
                    for m in re.findall(r"(?im)^\s*sitemap:\s*(\S+)", body):
                        _cand_url(state, k, m)
                elif r["path"] == "/sitemap.xml":
                    for m in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body):
                        _cand_url(state, k, m)
                # spec OpenAPI/Swagger (json/yaml): record_http -> expand_doc (TASK 25c: chi GET, servers/basePath,
                # tham so example/default) -> hang extracted_verify
        return Plan("worker", spec, apply)

    if action == "extracted_verify":
        reqs = [dict(_origin_req(k, pth, ip, rid="doc:" + pth), head=DOC_CAP) for pth in p["docs"]] + \
            [_origin_req(k, pth, ip, rid=pth) for pth in p["paths"]]
        spec = {"kind": "http", "cap": cap, "requests": reqs}

        def apply(res):
            for pth in p["docs"]:
                state.xdocs_done.setdefault(k, set()).add(pth)
            for pth in p["paths"]:                  # da thu (ke ca khi het ngan sach giua chung) -> khong lap
                state.xcands.get(k, set()).discard(pth)
            for r in res or []:
                record_http(state, action, k, r["path"], r["resp"])
                state.cands.get(k, set()).discard(r["path"])
                note_json_id(state, k, r["path"], r["resp"])
        return Plan("worker", spec, apply)

    if action in CRAWL:
        seeds = ["/"] + sorted(state.cands.get(k, set()) - {"/"})
        spec = {"kind": "crawl", "cap": cap, "max_depth": p["max_depth"],
                "origin": {"scheme": split_okey(k)[0], "host": split_okey(k)[1], "port": split_okey(k)[2],
                           "connect": ip}, "seeds": seeds}

        def apply(res):
            res = res or {"pages": [], "js": [], "ext": []}
            for pg in res["pages"]:
                record_http(state, action, k, pg["path"], pg["resp"])
                state.cands.get(k, set()).discard(pg["path"])
                note_json_id(state, k, pg["path"], pg["resp"])
            for j in res["js"]:
                state.js.setdefault(k, set()).add(j)
            for u in res["ext"]:
                _cand_url(state, k, u)
        return Plan("worker", spec, apply)

    if action == "js_link_extract":
        spec = {"kind": "js", "cap": cap, "files": p["files"],
                "origin": {"scheme": split_okey(k)[0], "host": split_okey(k)[1], "port": split_okey(k)[2],
                           "connect": ip}}

        def apply(res):
            seen = state.js_seen.setdefault(k, set())
            state.js_pending.discard(k)                     # luot nay da chay; chi dat lai neu sinh chunk MOI
            for f in res or []:
                state.js.get(k, set()).discard(f["path"])
                seen.add(f["path"])
                for pth in list(f["paths"]) + [param_instance(state, k, b, suf) for b, suf in f.get("params") or []]:
                    add_extracted(state, k, pth)     # TASK 25a: ngan sach rieng (extracted_verify), khong vao crawl
                for j in f.get("js") or []:          # vong 2: chunk import tuong doi (TASK 25a: khong tran so file)
                    if j not in seen:
                        state.js.setdefault(k, set()).add(j)
                        state.js_pending.add(k)
        return Plan("worker", spec, apply)

    if action == "dirlist_expand":
        sp = split_okey(k)
        spec = {"kind": "dirlist", "cap": cap, "dirs": p["dirs"], "max_entries": p["max_entries"],
                "max_depth": p["max_depth"], "max_subdirs": p["max_subdirs"],
                "origin": {"scheme": sp[0], "host": sp[1], "port": sp[2], "connect": ip}}

        def apply(res):
            for pg in (res or {}).get("pages", []):
                record_http(state, action, k, pg["path"], pg["resp"])
                state.cands.get(k, set()).discard(pg["path"])
        return Plan("worker", spec, apply)

    if action in CD_LIST or action == "cd_tech_specific":
        words = RS.load_wordlist(p["wordlist"])
        nx = nx_paths(state, k, action)[:p["calib"]]
        reqs = [_origin_req(k, pth, ip, rid="nx" + pth) for pth in nx] + [_origin_req(k, w, ip, rid=w) for w in words]
        spec = {"kind": "http", "cap": cap, "requests": reqs}

        def apply(res):
            res = res or []
            if nx:
                byp = {r["path"]: r["resp"] for r in res}
                samples = nx_samples(k, nx, byp)
                if len(samples) == len(nx):
                    state.fps[k] = fingerprint(samples)
                    state.needs_slash[k] = needs_slash(samples)
            for r in res:
                if r["rid"].startswith("nx/"):
                    continue
                record_http(state, action, k, r["path"], r["resp"])
        return Plan("worker", spec, apply)

    if action in ("nuclei_tech", "nuclei_exposure_info"):
        spec = {"group": p["group"], "url": k, "ip": ip, "cap": cap}

        def apply(findings):
            for fnd in findings or []:
                url = fnd["matched"]
                pu = urlsplit(url)
                pth = (pu.path or "/") + ("?" + pu.query if pu.query else "")
                resp = fnd.get("resp") or {"status": None}
                lab = record_http(state, action, k, pth, resp)
                if lab.label != "exists":
                    continue
                if action == "nuclei_tech":
                    for t in nuclei_tech_names(fnd):
                        state.tech.setdefault(k, set()).add(t)
                        state.add_fact("technology", t, action, origin=k, template=fnd["template"])
                else:
                    for rule in nuclei_exposure_rules(fnd) | exposures_of(pth, resp):
                        state.add_fact("exposure", f"{rule}:{canon_url(url)}", action, rule=rule, origin=k, path=pth,
                                       template=fnd["template"])
        return Plan("nuclei", spec, apply)
    raise KeyError(action)


def _cand_url(state, k, u):
    p = urlsplit(urljoin(k + "/", u))
    if not p.hostname:
        return
    if state.in_scope_name(p.hostname):
        state.add_name(p.hostname, "link")
    lk = okey(p.scheme, p.hostname.lower(), p.port or {"http": 80, "https": 443}.get(p.scheme, 0))
    state.cands.setdefault(lk, set()).add((p.path or "/") + ("?" + p.query if p.query else ""))


# ---------------------------------------------------------------- nuclei -> ten cong nghe / quy tac exposure
_TECH_ALIAS = {"apache-httpd": "apache", "apache-http-server": "apache", "httpd": "apache",
               "owasp-juice-shop": "juice-shop", "juiceshop": "juice-shop", "minio-console": "minio",
               "minio-browser": "minio", "phpmyadmin-panel": "phpmyadmin", "wordpress-cms": "wordpress",
               "express": "node", "expressjs": "node", "nodejs": "node", "golang": "go", "modsecurity": "modsecurity-crs",
               "owasp-crs": "modsecurity-crs", "prometheus-metrics": "prometheus",
               "nginxgeneric": "nginx", "nginx-generic": "nginx"}
_SUFFIX = re.compile(r"-(detect|detection|version|fingerprint|panel|login|dashboard|exposure|tech|generic)$")


def norm_tech(name):
    n = name.strip().lower().replace(" ", "-").replace("_", "-")
    for _ in range(2):
        n = _SUFFIX.sub("", n)
    return _TECH_ALIAS.get(n, n)


def nuclei_tech_names(fnd):
    names = set()
    if fnd.get("matcher"):
        names.add(norm_tech(fnd["matcher"]))
    if fnd["template"] not in ("tech-detect", "waf-detect"):
        names.add(norm_tech(fnd["template"]))
    return {n for n in names if n}


def nuclei_exposure_rules(fnd):
    tags = set(fnd.get("tags") or [])
    tid = fnd["template"]
    out = set()
    if tags & {"swagger", "openapi", "api-docs"} or re.search(r"swagger|openapi|api-doc", tid):
        out.add("api_docs")
    if tags & {"listing", "dir-listing"} or "listing" in tid:
        out.add("dir_listing")
    if tags & {"metrics", "prometheus"} or "metrics" in tid:
        out.add("metrics_unauth")
    if tags & {"backup", "config"} or re.search(r"backup|config", tid):
        out.add("backup_config")
    if tags & {"panel", "login"}:
        out.add("admin_login")
    if "version" in tid or "readme" in tid or "changelog" in tid:
        out.add("version_disclosure")
    return out


# ---------------------------------------------------------------- DAG
def dag():
    nodes = [{"id": n, "num": num, "group": g, "target": t, "precondition": pre, "produces": prod,
              "passive": n in PASSIVE} for num, n, g, t, pre, prod in SPEC]
    consumes = {
        "tls_san": ["ip", "open_port", "domain_dns"], "ports_web": ["ip"], "ports_web_alt": ["ip"],
        "ports_admin": ["ip"], "ports_top1000": ["ip"], "http_probe": ["open_port", "ip", "domain_dns"],
        "vhost_enum": ["service"], "js_link_extract": ["js_url"], "cd_tech_specific": ["live_origin", "technology"]}
    for n in ("tech_fingerprint", "robots_sitemap", "crawl_shallow", "crawl_deep", "openapi_probe", "cd_generic",
              "cd_api", "cd_admin", "cd_backup_config", "nuclei_tech", "nuclei_exposure_info"):
        consumes[n] = ["live_origin"]
    consumes["crawl_shallow"].append("candidate_url")
    consumes["crawl_deep"] = ["live_origin", "candidate_url"]
    consumes["crawl_deep_large"] = ["live_origin", "candidate_url"]
    consumes["dirlist_expand"] = ["live_origin", "listing_dir"]
    consumes["ip_sweep"] = ["allow_cidrs (ROE)"]
    consumes["dns_brute_small"] = consumes["dns_brute_large"] = ["domain_dns (ten chua phan giai, tuy chon)"]
    edges = []
    for num, n, g, t, pre, prod in SPEC:
        for m, needs in consumes.items():
            for need in needs:
                base = need.split(" ")[0]
                if any(x.split(":")[0] == base for x in prod) and n != m:
                    edges.append({"from": n, "to": m, "via": base})
    for nd in nodes:
        nd["consumes"] = consumes.get(nd["id"], [])
    return {"nodes": nodes, "edges": edges, "order_fixed_all": ORDER}


def dag_dot(d):
    lines = ["digraph actions {", "  rankdir=LR; node [shape=box, fontsize=10];"]
    for n in d["nodes"]:
        lines.append(f'  "{n["id"]}" [label="{n["num"]}. {n["id"]}\\n{n["precondition"]}"'
                     + (', style=dashed' if n["passive"] else '') + "];")
    seen = set()
    for e in d["edges"]:
        k = (e["from"], e["to"])
        if k in seen:
            continue
        seen.add(k)
        lines.append(f'  "{e["from"]}" -> "{e["to"]}" [label="{e["via"]}", fontsize=8];')
    lines.append("}")
    return "\n".join(lines) + "\n"
