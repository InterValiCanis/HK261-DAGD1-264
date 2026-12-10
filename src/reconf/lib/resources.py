"""Tai nguyen cua thu vien action (P4): wordlist SecLists ghim commit + allowlist template nuclei ghim release.

Wordlist: CHI lay tu SecLists @ SECLISTS_COMMIT (sparse checkout trong RECON_DATA_DIR; Windows: D:), cat N dong HOP LE dau tien (bo dong trong,
chu thich, dong co khoang trang/ky tu dieu khien). Ghi sha256 cua file nguon va cua list da cat
(exports/p4/wordlists.json). KHONG them muc nao tu manifest GT / gt.json.

Nuclei: release nuclei-templates @ NUCLEI_TEMPLATES_TAG. Allowlist = template HTTP, severity info, tag tech HOAC exposure,
KHONG co tag cam; loai template self-contained / flow / code / headless / interactsh / payload tu file / URL tuyet doi.
c_max cua action nuclei = tong so request KHAI BAO cua cac template duoc chon (path x to hop payload, raw x to hop).
"""
import glob, hashlib, itertools, json, os, re, shutil, subprocess

import yaml

from reconf.lib import hostenv as HE

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
LAB_CACHE = HE.lab_cache()                      # RANGE_LAB_CACHE | <RECON_DATA_DIR>/lab-cache
SECLISTS = os.path.join(LAB_CACHE, "SecLists")
SECLISTS_COMMIT = "d768eca266c5332ba677e03db1a7f4b41e4e1eb4"
NUCLEI_TEMPLATES = os.path.join(LAB_CACHE, "nuclei-templates")
NUCLEI_TEMPLATES_TAG = "v10.5.4"
NUCLEI_TEMPLATES_COMMIT = "e7a2f7f0267cc447568b0463bf398a85685e6793"
WL_DIR = os.path.join(LAB_CACHE, "wordlists-p4")
NUCLEI_ALLOW_DIR = os.path.join(LAB_CACHE, "nuclei-allow")
EXPORT = os.path.join(ROOT, "exports", "p4")

# id -> (duong dan trong SecLists, N dong dau, loai). List xep theo BANG CHU CAI (common, quickhits, wordpress.fuzz,
# golang, mazen160) -> lay TOAN BO (cat N dong dau cua list a-z chi phu a..c, lech); list xep theo tan suat -> cat N.
WORDLISTS = {
    "dns_small": ("Discovery/DNS/subdomains-top1million-5000.txt", 100, "dns"),
    "dns_large": ("Discovery/DNS/subdomains-top1million-5000.txt", 2000, "dns"),
    "vhost": ("Discovery/DNS/subdomains-top1million-5000.txt", 100, "dns"),
    "ports_top1000": ("Discovery/Infrastructure/nmap-ports-top1000.txt", 1000, "ports"),
    "cd_generic": ("Discovery/Web-Content/common.txt", 5000, "path"),
    "cd_api": ("Discovery/Web-Content/api/api-endpoints.txt", 300, "path"),
    "cd_admin": ("Discovery/Web-Content/File-Extensions-Universal-SVNDigger-Project/context/admin.txt", 500, "path"),
    "cd_backup_config": ("Discovery/Web-Content/quickhits.txt", 3000, "path"),
    "tech_wordpress": ("Discovery/Web-Content/CMS/wordpress.fuzz.txt", 2000, "path"),
    "tech_php": ("Discovery/Web-Content/Programming-Language-Specific/Common-PHP-Filenames.txt", 1000, "path"),
    "tech_go": ("Discovery/Web-Content/Programming-Language-Specific/golang.txt", 300, "path"),
    # SecLists @ commit ghim KHONG co list rieng cho Node.js -> dung list endpoint API pho bien cua backend JS/REST
    "tech_node": ("Discovery/Web-Content/common-api-endpoints-mazen160.txt", 300, "path"),
}
TECH_LIST = {"wordpress": "tech_wordpress", "php": "tech_php", "go": "tech_go", "node": "tech_node"}

FORBIDDEN_TAGS = {"default-login", "brute", "bruteforce", "fuzz", "fuzzing", "intrusive", "dos", "rce", "sqli", "xss",
                  "lfi", "ssrf"}
_BAD_KEYS = {"flow", "code", "javascript", "headless", "dns", "network", "tcp", "ssl", "file", "websocket", "whois",
             "workflows", "multi"}
_DNS_OK = re.compile(r"^[a-z0-9][a-z0-9_-]*(\.[a-z0-9_-]+)*$")


def _sha_file(p):
    """sha256 cua NOI DUNG LF (CRLF -> LF): khong phu thuoc core.autocrlf / he dieu hanh checkout."""
    return sha256_lf(p)


def sha256_lf(p):
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


def _sha_lines(lines):
    return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()


def seclists_head():
    return subprocess.run(["git", "-C", SECLISTS, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def _valid(entry, kind):
    if not entry or entry.startswith("#") or any(c.isspace() or ord(c) < 32 or ord(c) > 126 for c in entry):
        return False
    if kind == "dns":
        return bool(_DNS_OK.match(entry.lower()))
    return True


def cut(wid):
    rel, n, kind = WORDLISTS[wid]
    src = os.path.join(SECLISTS, rel)
    with open(src, encoding="utf-8", errors="replace") as fh:
        raw = [ln.rstrip("\r\n") for ln in fh]
    if kind == "ports":
        ports = []
        for part in ",".join(raw).split(","):
            part = part.strip()
            if not part:
                continue
            lo, _, hi = part.partition("-")
            ports += [str(p) for p in range(int(lo), int(hi or lo) + 1)]
        return src, ports[:n]
    out, seen = [], set()
    for ln in raw:
        e = ln.strip()
        if not _valid(e, kind):
            continue
        e = e.lower() if kind == "dns" else "/" + e.lstrip("/")
        if e in seen:
            continue
        seen.add(e)
        out.append(e)
        if len(out) == n:
            break
    return src, out


def build_wordlists():
    head = seclists_head()
    if head != SECLISTS_COMMIT:
        raise SystemExit(f"SecLists HEAD {head} != commit ghim {SECLISTS_COMMIT}")
    os.makedirs(WL_DIR, exist_ok=True)
    man = {"seclists_repo": "https://github.com/danielmiessler/SecLists", "commit": SECLISTS_COMMIT, "lists": {}}
    for wid, (rel, n, kind) in WORDLISTS.items():
        src, lines = cut(wid)
        with open(os.path.join(WL_DIR, wid + ".txt"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")
        man["lists"][wid] = {"source": rel, "source_sha256": _sha_file(src), "n_requested": n, "n": len(lines),
                             "kind": kind, "sha256": _sha_lines(lines)}
    os.makedirs(EXPORT, exist_ok=True)
    from reconf.lib.storage import write_json_atomic
    write_json_atomic(os.path.join(EXPORT, "wordlists.json"), man)
    return man


def wordlists_manifest():
    with open(os.path.join(EXPORT, "wordlists.json"), encoding="utf-8") as fh:
        return json.load(fh)


_WL_CACHE = {}


def load_wordlist(wid):
    if wid not in _WL_CACHE:
        with open(os.path.join(WL_DIR, wid + ".txt"), encoding="utf-8") as fh:
            lines = [ln.rstrip("\n") for ln in fh if ln.strip()]
        want = wordlists_manifest()["lists"][wid]["sha256"]
        if _sha_lines(lines) != want:
            raise ValueError(f"wordlist {wid}: sha256 khong khop manifest")
        _WL_CACHE[wid] = lines
    return list(_WL_CACHE[wid])


# ---------------------------------------------------------------- nuclei allowlist
def _tags(info):
    t = info.get("tags") or []
    if isinstance(t, str):
        t = t.split(",")
    return {x.strip().lower() for x in t if x and x.strip()}


def _payload_combos(blk):
    pl = blk.get("payloads")
    if not pl:
        return 1
    sizes = []
    for v in pl.values():
        if isinstance(v, list):
            sizes.append(len(v))
        else:
            return None                          # payload tu file/helper -> khong dem tinh duoc -> loai
    attack = (blk.get("attack") or "batteringram").lower()
    if attack == "clusterbomb":
        n = 1
        for s in sizes:
            n *= s
        return n
    return max(sizes)


_BASE_OK = re.compile(r"^\{\{(BaseURL|RootURL)\}\}")


def template_requests(doc):
    """So request KHAI BAO (chan tren) cua 1 template HTTP; None neu khong dem duoc / khong cho phep."""
    if set(doc) & _BAD_KEYS:
        return None
    blocks = doc.get("http") or doc.get("requests")
    if not isinstance(blocks, list) or not blocks:
        return None
    total = 0
    for blk in blocks:
        if blk.get("self-contained") or doc.get("self-contained") or blk.get("fuzzing") or blk.get("redirects") \
                or blk.get("host-redirects") or blk.get("race") or blk.get("threads"):
            return None
        txt = json.dumps(blk)
        if "interactsh" in txt:
            return None
        combos = _payload_combos(blk)
        if combos is None:
            return None
        if blk.get("raw"):
            n = len(blk["raw"])
        else:
            paths = blk.get("path") or []
            if not paths or not all(_BASE_OK.match(str(p)) for p in paths):
                return None
            n = len(paths)
        total += n * combos
    return total


def build_nuclei_allowlist():
    head = subprocess.run(["git", "-C", NUCLEI_TEMPLATES, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != NUCLEI_TEMPLATES_COMMIT:
        raise SystemExit(f"nuclei-templates HEAD {head} != {NUCLEI_TEMPLATES_COMMIT}")
    sel = {"tech": [], "exposure": []}
    excluded = {"forbidden_tag": 0, "not_info": 0, "not_countable": 0}
    found = glob.glob(os.path.join(NUCLEI_TEMPLATES, "http", "**", "*.yaml"), recursive=True)
    # thu tu on dinh moi he dieu hanh: sap theo duong dan POSIX tuong doi (khong theo dau phan cach cua OS)
    for p in sorted(found, key=lambda x: os.path.relpath(x, NUCLEI_TEMPLATES).replace("\\", "/")):
        try:
            with open(p, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(doc, dict):
            continue
        info = doc.get("info") or {}
        tags = _tags(info)
        if not tags & {"tech", "exposure"}:
            continue
        if tags & FORBIDDEN_TAGS:
            excluded["forbidden_tag"] += 1
            continue
        if str(info.get("severity", "")).lower() != "info":
            excluded["not_info"] += 1
            continue
        n = template_requests(doc)
        if not n:
            excluded["not_countable"] += 1
            continue
        group = "tech" if "tech" in tags else "exposure"
        sel[group].append({"id": doc.get("id"), "path": os.path.relpath(p, NUCLEI_TEMPLATES).replace("\\", "/"),
                           "requests": n, "tags": sorted(tags), "sha256": _sha_file(p)})
    if os.path.isdir(NUCLEI_ALLOW_DIR):
        shutil.rmtree(NUCLEI_ALLOW_DIR)
    for g, items in sel.items():
        d = os.path.join(NUCLEI_ALLOW_DIR, g)
        os.makedirs(d)
        for t in items:
            shutil.copy(os.path.join(NUCLEI_TEMPLATES, t["path"]), os.path.join(d, t["id"] + ".yaml"))
    out = {"repo": "https://github.com/projectdiscovery/nuclei-templates", "tag": NUCLEI_TEMPLATES_TAG,
           "commit": NUCLEI_TEMPLATES_COMMIT, "forbidden_tags": sorted(FORBIDDEN_TAGS),
           "rule": "http, severity=info, tag tech|exposure, khong tag cam, dem duoc request", "excluded": excluded,
           "groups": {g: {"templates": len(v), "requests": sum(t["requests"] for t in v), "items": v}
                      for g, v in sel.items()}}
    os.makedirs(EXPORT, exist_ok=True)
    from reconf.lib.storage import write_json_atomic
    write_json_atomic(os.path.join(EXPORT, "nuclei_allowlist.json"), out)
    return out


_NA = None


def nuclei_allowlist():
    global _NA
    if _NA is None:
        with open(os.path.join(EXPORT, "nuclei_allowlist.json"), encoding="utf-8") as fh:
            _NA = json.load(fh)
    return _NA


NUCLEI_ALLOWLIST_JSON = os.path.join(EXPORT, "nuclei_allowlist.json")


def nuclei_allowlist_sha256():
    """sha256 cua chinh file allowlist (ghi vao run_manifest)."""
    from reconf.actions.nuclei_guard import sha256_file
    return sha256_file(NUCLEI_ALLOWLIST_JSON)


def nuclei_allowed(group):
    """{ten file trong NUCLEI_ALLOW_DIR/<group>: sha256} theo allowlist (file chep = id.yaml, byte y het nguon)."""
    return {t["id"] + ".yaml": t["sha256"] for t in nuclei_allowlist()["groups"][group]["items"]}


def nuclei_allowed_all():
    """Hop cac nhom (cho thu muc con tu chon cua fixture/audit)."""
    out = {}
    for g in sorted(nuclei_allowlist()["groups"]):
        out.update(nuclei_allowed(g))
    return out


if __name__ == "__main__":
    m = build_wordlists()
    print(json.dumps({k: (v["n"], v["sha256"][:12]) for k, v in m["lists"].items()}))
    a = build_nuclei_allowlist()
    print(json.dumps({g: (v["templates"], v["requests"]) for g, v in a["groups"].items()}), a["excluded"])
