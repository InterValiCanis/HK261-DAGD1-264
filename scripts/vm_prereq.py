"""Dieu kien tien quyet cua mot may chay lab (goi tu scripts/bootstrap_vm.sh; chay duoc ca tren Windows).

    python scripts/vm_prereq.py images              -> in danh sach image ghim digest (1 dong/ image)
    python scripts/vm_prereq.py pull                -> docker pull theo digest (image cong khai)
    python scripts/vm_prereq.py store               -> kho image phai giong may tham chieu (containerd); khac -> DUNG
                                                       + in DUNG lenh can chay (khong tu sua cau hinh he thong)
    python scripts/vm_prereq.py local [--load DIR]  -> image tu build (range/*): --load: kiem canon-manifest, docker
                                                       load MOI *.tar truoc; co dung ID ghim -> bo qua build; chua co
                                                       -> build; lech ghim -> DUNG
    python scripts/vm_prereq.py resources           -> SecLists + nuclei-templates dung commit, sinh lai wordlist /
                                                       allowlist, so hash voi ban trong git, lech -> DUNG
    python scripts/vm_prereq.py profile [--pytest RC] [--canary RC]  -> exports/machine_profile.json

Moi lan tai (docker pull, git clone, build) o muc Docker HOST, khong tu mang lab. Ma thoat != 0 = DUNG.
"""
import json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts")]
from reconf.lib import hostenv as HE  # noqa: E402

PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9./_-]*(?::[A-Za-z0-9._-]+)?)@sha256:([0-9a-f]{64})")
SCAN = [os.path.join(ROOT, "range", "catalog.yaml"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "src"),
        os.path.join(ROOT, "scripts")]
LOCAL_PREFIX = "range/"                       # image build tai cho (scripts/build_apps.py)
LOCAL_BUILD = {"range/minio": "minio", "range/petclinic": "petclinic", "range/caddy-ratelimit": "caddy-ratelimit"}
PROFILE = os.path.join(ROOT, "exports", "machine_profile.json")
TRACKED = ["exports/p4/wordlists.json", "exports/p4/nuclei_allowlist.json"]


def sh(args, check=False, **kw):
    kw.setdefault("capture_output", True)
    return subprocess.run(args, text=True, encoding="utf-8", errors="replace", check=check, **kw)


def _files(paths):
    for p in paths:
        if os.path.isfile(p):
            yield p
            continue
        for d, dirs, fs in os.walk(p):
            dirs[:] = [x for x in dirs if x not in ("__pycache__", "build", "_src")]
            for f in fs:
                if f.endswith((".py", ".yaml", ".yml")) and not f.startswith("test_"):
                    yield os.path.join(d, f)


def pinned_images(paths=None):
    """{repo[:tag]@sha256:digest} duoc mot file trong range/catalog.yaml hoac ma nguon tham chieu (sap xep)."""
    out = set()
    for f in _files(paths or SCAN):
        for name, dig in PIN.findall(open(f, encoding="utf-8", errors="replace").read()):
            out.add(f"{name}@sha256:{dig}")
    return sorted(out)


def is_local(ref):
    return ref.startswith(LOCAL_PREFIX)


def repo_of(ref):
    return ref.split("@")[0].rsplit(":", 1)[0] if ":" in ref.split("@")[0].split("/")[-1] else ref.split("@")[0]


def image_id(ref, run=sh):
    r = run(["docker", "image", "inspect", "-f", "{{.Id}}", ref])
    return r.stdout.strip() if r.returncode == 0 else None


def local_status(ref, run=sh):
    """Image build tai cho: ID (= digest tren containerd store) phai bang digest ghim. -> (ok, chi tiet)."""
    want = "sha256:" + ref.split("@sha256:")[1]
    repo = repo_of(ref)
    r = run(["docker", "image", "ls", "--no-trunc", "--format", "{{.Repository}} {{.ID}}", repo])
    ids = {ln.split()[1] for ln in r.stdout.splitlines() if ln.split()[:1] == [repo]}
    if not ids:
        return False, "thieu"
    return (want in ids), ("khop" if want in ids else f"ID {sorted(ids)} != ghim {want}")


def cmd_pull(run=sh):
    bad = []
    for ref in pinned_images():
        if is_local(ref):
            continue
        if image_id(ref, run) is None and run(["docker", "pull", "-q", ref], capture_output=False).returncode != 0:
            bad.append(ref)
    for b in bad:
        print("DUNG: khong pull duoc", b, file=sys.stderr)
    return 1 if bad else 0


CANON_MANIFEST = "canon-manifest.json"
# Kho image cua MAY THAM CHIEU (Docker Desktop 27.5.1, do 2026-12-10: `docker info -f '{{json .DriverStatus}}'` ->
# [["driver-type","io.containerd.snapshotter.v1"]]). ID ghim cua image tu build = digest OCI index/manifest (kho
# containerd). Kho overlay2 co dien lay ID = digest CONFIG -> cung mot tar ra ID khac -> moi may PHAI cung kho.
REFERENCE_STORE = "containerd"
STORE_FIX = """Kho image cua may nay: {kind}; may tham chieu: containerd (io.containerd.snapshotter.v1).
Chay DUNG cac lenh sau (gop vao daemon.json neu da co), roi chay lai bootstrap:

  sudo mkdir -p /etc/docker
  sudo python3 -c 'import json,os;p="/etc/docker/daemon.json";d=json.load(open(p)) if os.path.exists(p) else {{}};d.setdefault("features",{{}})["containerd-snapshotter"]=True;json.dump(d,open(p,"w"),indent=2)'
  sudo systemctl restart docker
  docker info -f '{{{{json .DriverStatus}}}}'     # phai co "io.containerd.snapshotter.v1"

(Image da co trong kho cu khong hien o kho moi; bootstrap se pull/nap lai.)"""


def store_kind(run=sh):
    """'containerd' | 'classic:<driver>' | None (khong goi duoc docker)."""
    r = run(["docker", "info", "-f", "{{.Driver}}|{{json .DriverStatus}}"])
    if r.returncode != 0:
        return None
    drv, _, st = r.stdout.strip().partition("|")
    return "containerd" if "io.containerd.snapshotter" in st else f"classic:{drv}"


def cmd_store(run=sh, out=sys.stdout):
    k = store_kind(run)
    if k == REFERENCE_STORE:
        print(f"kho image: {k} (= may tham chieu)", file=out)
        return 0
    print("DUNG: " + STORE_FIX.format(kind=k or "khong doc duoc (docker info loi)"), file=out)
    return 1


def sha256_file(p, buf=1 << 20):
    import hashlib
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(buf), b""):
            h.update(b)
    return h.hexdigest()


def local_images():
    """Image tu build ghim trong catalog/ma nguon: [(ten, ref ghim)] - range/minio, range/petclinic, ... (MOI range/*)."""
    return [(LOCAL_BUILD.get(repo_of(r), repo_of(r).split("/")[-1]), r) for r in pinned_images() if is_local(r)]


def tar_index_digest(tar):
    """Digest image ma kho containerd se gan khi `docker load` tar nay (index.json -> manifests[0].digest)."""
    import tarfile
    with tarfile.open(tar) as tf:
        idx = json.load(tf.extractfile("index.json"))
    return (idx.get("manifests") or [{}])[0].get("digest")


def verify_canon(load_dir):
    """canon-manifest.json + sha256 tung file. -> (ok, [loi])."""
    mp = os.path.join(load_dir, CANON_MANIFEST)
    if not os.path.exists(mp):
        return False, [f"thieu {mp} (tao bang scripts/export_canon_images.py tren may tham chieu)"]
    man = json.load(open(mp, encoding="utf-8"))
    errs = []
    for name, e in sorted(man["images"].items()):
        f = os.path.join(load_dir, e["file"])
        if not os.path.exists(f):
            errs.append(f"{name}: thieu {e['file']}")
        elif sha256_file(f) != e["sha256"]:
            errs.append(f"{name}: sha256 {e['file']} lech canon-manifest (file hong/khac)")
    tars = {f for f in os.listdir(load_dir) if f.endswith(".tar")}
    extra = tars - {e["file"] for e in man["images"].values()}
    errs += [f"{t}: khong co trong canon-manifest" for t in sorted(extra)]
    return not errs, errs


def cmd_local(load_dir=None, run=sh, build=None, images=None, log=print):
    """Image tu build. (1) --load DIR: kiem canon-manifest (sha256) roi docker load MOI *.tar TRUOC TIEN.
    (2) Tung image: da co DUNG ID ghim -> BO QUA build; chua co -> build; co nhung LECH ghim / build ra lech -> DUNG
    (khong build de len image chuan). In tung image: loaded / skipped build / built."""
    images = images if images is not None else local_images()
    loaded = set()
    if load_dir:
        ok, errs = verify_canon(load_dir)
        if not ok:
            for e in errs:
                log(f"DUNG: {e}")
            return 1
        for t in sorted(f for f in os.listdir(load_dir) if f.endswith(".tar")):
            r = run(["docker", "load", "-i", os.path.join(load_dir, t)])
            if r.returncode != 0:
                log(f"DUNG: docker load {t}: {(r.stderr or '').strip()[-300:]}")
                return 1
            loaded.add(t[:-4])
            log(f"loaded {t}")
    build = build or (lambda n: sh([sys.executable, os.path.join(ROOT, "scripts", "build_apps.py"), n],
                                   capture_output=False))
    rc = 0
    for name, ref in images:
        ok, why = local_status(ref, run)
        if ok:
            log(f"{name}: skipped build (ID khop ghim{', tu tar' if name in loaded else ''}) {ref.split('@')[1][:19]}")
            continue
        if why != "thieu":
            log(f"DUNG: {name}: {why} - khong build de; nap ban chuan: export_canon_images.py -> --load-images DIR")
            rc = 1
            continue
        build(name)
        ok, why = local_status(ref, run)
        if ok:
            log(f"{name}: built (ID khop ghim)")
        else:
            log(f"DUNG: {name}: build xong nhung {why}. Build Docker khong tai lap bit-cho-bit: nap ban chuan bang "
                "scripts/export_canon_images.py (may tham chieu) -> --load-images DIR")
            rc = 1
    return rc


def git_head(d):
    r = sh(["git", "-C", d, "rev-parse", "HEAD"])
    return r.stdout.strip() if r.returncode == 0 else None


def ensure_repo(url, d, commit, sparse=None):
    """Clone (sparse neu can) roi checkout DUNG commit; HEAD lech -> RuntimeError."""
    if not os.path.isdir(os.path.join(d, ".git")):
        os.makedirs(os.path.dirname(d), exist_ok=True)
        args = ["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "clone", "-q", "--filter=blob:none",
                "--no-checkout", "--config", "core.autocrlf=false", "--config", "core.eol=lf", url, d]
        sh(args, check=True, capture_output=False)
        if sparse:
            sh(["git", "-C", d, "sparse-checkout", "set"] + sparse, check=True)
        sh(["git", "-C", d, "checkout", "-q", commit], check=True)
    else:
        lf_checkout(d)
    head = git_head(d)
    if head != commit:
        raise RuntimeError(f"{d}: HEAD {head} != commit ghim {commit}")
    return head


def lf_checkout(d):
    """Ban clone cu (vd Windows core.autocrlf=true): dat autocrlf=false va checkout lai cay lam viec dang LF.
    Hash (resources.sha256_lf) da khong phu thuoc xuong dong; buoc nay de file tren dia giong nhau moi may."""
    cur = sh(["git", "-C", d, "config", "--get", "core.autocrlf"], check=False).stdout.strip()
    if cur == "false":
        return False
    sh(["git", "-C", d, "config", "core.autocrlf", "false"], check=True)
    sh(["git", "-C", d, "config", "core.eol", "lf"], check=True)
    sh(["git", "-C", d, "rm", "-q", "-r", "--cached", "."], check=True)
    sh(["git", "-C", d, "reset", "-q", "--hard"], check=True)
    return True


def tracked_diff(paths=TRACKED):
    """File da sinh lai khac ban trong git? -> danh sach file lech."""
    r = sh(["git", "-C", ROOT, "diff", "--name-only", "--"] + paths)
    return [x for x in r.stdout.split() if x]


def cmd_resources():
    from reconf.lib import resources as RS
    try:
        ensure_repo("https://github.com/danielmiessler/SecLists", RS.SECLISTS, RS.SECLISTS_COMMIT,
                    sparse=["Discovery"])
        ensure_repo("https://github.com/projectdiscovery/nuclei-templates", RS.NUCLEI_TEMPLATES,
                    RS.NUCLEI_TEMPLATES_COMMIT)
    except (RuntimeError, subprocess.CalledProcessError) as ex:
        print("DUNG:", ex, file=sys.stderr)
        return 1
    RS.build_wordlists()
    RS.build_nuclei_allowlist()
    bad = tracked_diff()
    if bad:
        print("DUNG: sinh lai khac ban trong git (hash lech):", bad, file=sys.stderr)
        return 1
    print("wordlist + allowlist Nuclei: khop git")
    return 0


def git_commit():
    return git_head(ROOT)


def docker_info(run=sh):
    r = run(["docker", "info", "-f", "{{json .}}"])
    try:
        d = json.loads(r.stdout)
    except ValueError:
        return {}
    return {k: d.get(k) for k in ("ServerVersion", "OperatingSystem", "KernelVersion", "NCPU", "MemTotal", "Driver",
                                  "DockerRootDir", "CgroupVersion")} | {
        "containerd_store": "containerd" in json.dumps(d.get("DriverStatus") or "") or d.get("Driver") == "overlayfs"}


def profile(pytest_rc=None, canary_rc=None, run=sh):
    imgs = pinned_images()
    local = {r: local_status(r, run)[1] for r in imgs if is_local(r)}
    missing = [r for r in imgs if not is_local(r) and image_id(r, run) is None]
    p = HE.profile() | {"commit": git_commit(), "docker": docker_info(run), "images_pinned": len(imgs),
                        "images_missing": missing, "local_images": local,
                        "pytest_rc": pytest_rc, "canary_rc": canary_rc}
    try:
        from reconf.lib import library as L
        p["library_config_sha256"] = L.library_config_sha256()
    except Exception as ex:  # noqa: BLE001
        p["library_config_sha256"] = None
        p["library_config_error"] = str(ex)[:200]
    p["ready"] = (not missing and all(v == "khop" for v in local.values()) and pytest_rc in (0, None)
                  and canary_rc in (0, None) and p["library_config_sha256"] is not None)
    return p


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "images"
    opt = lambda n: argv[argv.index(n) + 1] if n in argv else None  # noqa: E731
    if cmd == "images":
        print("\n".join(pinned_images()))
        return 0
    if cmd in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    if cmd == "store":
        return cmd_store()
    if cmd == "pull":
        return cmd_pull()
    if cmd == "local":
        return cmd_local(opt("--load"))
    if cmd == "resources":
        return cmd_resources()
    if cmd == "profile":
        rc = lambda v: None if v is None else int(v)  # noqa: E731
        p = profile(rc(opt("--pytest")), rc(opt("--canary")))
        os.makedirs(os.path.dirname(PROFILE), exist_ok=True)
        from reconf.lib.storage import write_json_atomic
        write_json_atomic(PROFILE, p)
        print(json.dumps({k: p[k] for k in ("machine_id", "commit", "ready", "images_missing", "local_images")}))
        return 0 if p["ready"] else 1
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
