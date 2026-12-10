"""Xuat ban CHUAN cua moi image tu build (range/*) tu MAY THAM CHIEU de VM nap thay vi build lai.

    python scripts/export_canon_images.py [--out DIR]
    mac dinh DIR = %USERPROFILE%\\canon (Windows) | ~/canon (Linux)

Voi tung image tu build ghim trong catalog/ma nguon (vm_prereq.local_images: minio, petclinic, caddy-ratelimit, moi
range/* khac): kho image phai la REFERENCE_STORE (containerd); image co trong kho voi DUNG ID ghim; `docker save` ->
DIR/<ten>.tar; index.json trong tar phai tro DUNG ID ghim (= ID kho containerd se gan khi `docker load`); ghi
DIR/canon-manifest.json {ten: tag, ref, id, file, sha256, bytes}. Thieu / lech -> DUNG (ma 1), khong ghi manifest.
Chep ca thu muc len VM roi: bash scripts/bootstrap_vm.sh --load-images <DIR tren VM>
"""
import json, os, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
import vm_prereq as VP  # noqa: E402


def default_out():
    return os.path.join(os.environ.get("USERPROFILE") or os.path.expanduser("~"), "canon")


def local_tag(ref, run=VP.sh):
    """Tag cuc bo (repo:tag) dang tro DUNG ID ghim -> chuoi hoac None."""
    want = "sha256:" + ref.split("@sha256:")[1]
    repo = VP.repo_of(ref)
    r = run(["docker", "image", "ls", "--no-trunc", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}", repo])
    for ln in r.stdout.splitlines():
        tag, _, iid = ln.partition(" ")
        if iid.strip() == want and not tag.endswith(":<none>"):
            return tag
    return None


def export(out, images=None, run=VP.sh, log=print):
    kind = VP.store_kind(run)
    if kind != VP.REFERENCE_STORE:
        log(f"DUNG: kho image may nay = {kind}, can {VP.REFERENCE_STORE} (ID ghim la ID theo kho containerd)")
        return 1, None
    images = images if images is not None else VP.local_images()
    os.makedirs(out, exist_ok=True)
    man = {"store": kind, "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "commit": subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True,
                                    text=True).stdout.strip(), "images": {}}
    for name, ref in images:
        want = "sha256:" + ref.split("@sha256:")[1]
        tag = local_tag(ref, run)
        if not tag:
            log(f"DUNG: {name}: khong co image nao trong kho mang ID ghim {want[:19]} ({VP.local_status(ref, run)[1]})")
            return 1, None
        f = os.path.join(out, f"{name}.tar")
        r = run(["docker", "save", "-o", f, tag])
        if r.returncode != 0:
            log(f"DUNG: docker save {tag}: {(r.stderr or '').strip()[-300:]}")
            return 1, None
        got = VP.tar_index_digest(f)
        if got != want:
            log(f"DUNG: {name}: index.json trong tar tro {got}, khong phai ID ghim {want}")
            return 1, None
        man["images"][name] = {"tag": tag, "ref": ref, "id": want, "file": f"{name}.tar",
                               "sha256": VP.sha256_file(f), "bytes": os.path.getsize(f)}
        log(f"{name}: {tag} -> {f} ({os.path.getsize(f) // 2**20} MiB, index {want[:19]})")
    with open(os.path.join(out, VP.CANON_MANIFEST), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(man, fh, indent=1)
    log(f"xong: {out}{os.sep}{VP.CANON_MANIFEST} ({len(man['images'])} image)")
    return 0, man


def main(argv):
    if "-h" in argv or "--help" in argv:
        print(__doc__)
        return 0
    out = argv[argv.index("--out") + 1] if "--out" in argv else default_out()
    return export(out)[0]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
