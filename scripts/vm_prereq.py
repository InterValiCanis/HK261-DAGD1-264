"""Dieu kien tien quyet cua mot may chay lab (goi tu scripts/bootstrap_vm.sh; chay duoc ca tren Windows).

    python scripts/vm_prereq.py images              -> in danh sach image ghim digest (1 dong/ image)
    python scripts/vm_prereq.py pull                -> docker pull theo digest (image cong khai)
    python scripts/vm_prereq.py local [--load DIR]  -> image tu build (range/*): co san / nap DIR/<ten>.tar / build;
                                                       ID phai BANG digest ghim trong catalog, lech -> DUNG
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


def cmd_local(load_dir=None, run=sh, build=None):
    """Thu tu: da co & khop -> xong; --load DIR/<app>.tar -> docker load; nguoc lai build_apps. Sau do PHAI khop."""
    rc = 0
    for ref in [r for r in pinned_images() if is_local(r)]:
        repo = repo_of(ref)
        ok, why = local_status(ref, run)
        if not ok and load_dir:
            tar = os.path.join(load_dir, LOCAL_BUILD.get(repo, repo.split("/")[-1]) + ".tar")
            if os.path.exists(tar):
                run(["docker", "load", "-i", tar])
                ok, why = local_status(ref, run)
        if not ok and why == "thieu":
            (build or (lambda n: sh([sys.executable, os.path.join(ROOT, "scripts", "build_apps.py"), n],
                                    capture_output=False)))(LOCAL_BUILD.get(repo, repo.split("/")[-1]))
            ok, why = local_status(ref, run)
        print(f"{ref}: {why}")
        if not ok:
            print(f"DUNG: {repo} lech digest ghim. Build Docker khong tai lap bit-cho-bit: nap ban chuan bang "
                  f"`docker save` tu may tham chieu roi `--load DIR`.", file=sys.stderr)
            rc = 1
    return rc


def git_head(d):
    r = sh(["git", "-C", d, "rev-parse", "HEAD"])
    return r.stdout.strip() if r.returncode == 0 else None


def ensure_repo(url, d, commit, sparse=None):
    """Clone (sparse neu can) roi checkout DUNG commit; HEAD lech -> RuntimeError."""
    if not os.path.isdir(os.path.join(d, ".git")):
        os.makedirs(os.path.dirname(d), exist_ok=True)
        args = ["git", "clone", "-q", "--filter=blob:none", "--no-checkout", url, d]
        sh(args, check=True, capture_output=False)
        if sparse:
            sh(["git", "-C", d, "sparse-checkout", "set"] + sparse, check=True)
        sh(["git", "-C", d, "checkout", "-q", commit], check=True)
    head = git_head(d)
    if head != commit:
        raise RuntimeError(f"{d}: HEAD {head} != commit ghim {commit}")
    return head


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
