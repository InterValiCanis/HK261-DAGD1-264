"""Image tu build: xuat ban chuan, nap TRUOC roi bo qua build, kiem kho image (fixture image nho tu build, docker that).

Bao loi hien truong (2 VM o 5e211e5): co --load-images ma van build de; sot caddy-ratelimit; ID lech ghim.
"""
import io, json, os, subprocess, sys, uuid

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
import vm_prereq as VP  # noqa: E402
import export_canon_images as EC  # noqa: E402


class R:
    def __init__(self, out="", rc=0, err=""):
        self.stdout, self.returncode, self.stderr = out, rc, err


# ------------------------------------------------------------------ kho image (khong can docker)
def test_store_classic_stops_with_exact_commands():
    buf = io.StringIO()
    rc = VP.cmd_store(run=lambda a: R('overlay2|[["Backing Filesystem","extfs"],["Supports d_type","true"]]'), out=buf)
    msg = buf.getvalue()
    assert rc == 1 and "classic:overlay2" in msg
    assert '"containerd-snapshotter"]=True' in msg and "sudo systemctl restart docker" in msg
    assert "docker info -f '{{json .DriverStatus}}'" in msg                    # lenh kiem lai in dung cu phap


def test_store_containerd_passes():
    buf = io.StringIO()
    assert VP.cmd_store(run=lambda a: R('overlayfs|[["driver-type","io.containerd.snapshotter.v1"]]'), out=buf) == 0


def test_store_fix_command_is_valid_python_that_merges(tmp_path):
    """Lenh python in ra (bo sudo) gop dung vao daemon.json da co, giu khoa cu."""
    line = next(ln for ln in VP.STORE_FIX.format(kind="x").splitlines() if "python3 -c" in ln)
    code = line.split("python3 -c ", 1)[1].strip().strip("'").replace("/etc/docker/daemon.json",
                                                                       str(tmp_path / "d.json").replace("\\", "/"))
    (tmp_path / "d.json").write_text('{"log-driver": "json-file"}')
    subprocess.run([sys.executable, "-c", code], check=True)
    d = json.loads((tmp_path / "d.json").read_text())
    assert d == {"log-driver": "json-file", "features": {"containerd-snapshotter": True}}


def test_all_self_built_images_listed():
    names = {n for n, _ in VP.local_images()}
    assert names == {"minio", "petclinic", "caddy-ratelimit"}                    # khong sot caddy-ratelimit


# ------------------------------------------------------------------ docker that: fixture image nho
def _docker_containerd():
    try:
        return VP.store_kind() == "containerd"
    except OSError:
        return False


pytestmark_docker = pytest.mark.skipif(not _docker_containerd(), reason="can docker voi kho containerd")


def _build(tmp, repo, content):
    d = tmp / f"ctx_{uuid.uuid4().hex[:6]}"
    d.mkdir()
    (d / "f.txt").write_text(content)
    (d / "Dockerfile").write_text("FROM scratch\nCOPY f.txt /f.txt\n")
    subprocess.run(["docker", "build", "-q", "-t", f"{repo}:1", str(d)], check=True, capture_output=True)
    return subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", f"{repo}:1"], check=True,
                          capture_output=True, text=True).stdout.strip()


def _rmi(repo):
    ids = subprocess.run(["docker", "image", "ls", "-q", "--no-trunc", repo], capture_output=True, text=True).stdout.split()
    if ids:
        subprocess.run(["docker", "image", "rm", "-f", *ids], capture_output=True)


@pytest.fixture
def canon(tmp_path):
    """Image fixture 'rangetest/fx<id>' build that, xuat ban chuan bang CHINH export_canon_images.export."""
    repo = f"rangetest/fx{uuid.uuid4().hex[:8]}"
    iid = _build(tmp_path, repo, "canon " + repo)
    ref = f"{repo}:1@{iid}"
    out = tmp_path / "canon"
    rc, man = EC.export(str(out), images=[("fx", ref)], log=lambda *a: None)
    assert rc == 0 and man["images"]["fx"]["id"] == iid
    yield repo, ref, iid, out, tmp_path
    _rmi(repo)


@pytest.mark.docker
@pytestmark_docker
def test_tar_with_pinned_id_loads_and_skips_build(canon):
    repo, ref, iid, out, _ = canon
    _rmi(repo)
    assert VP.local_status(ref) == (False, "thieu")
    built, logs = [], []
    rc = VP.cmd_local(load_dir=str(out), images=[("fx", ref)], build=built.append, log=logs.append)
    assert rc == 0 and built == []                                               # KHONG build
    assert "loaded fx.tar" in logs and any(x.startswith("fx: skipped build") for x in logs)
    assert VP.local_status(ref) == (True, "khop")


@pytest.mark.docker
@pytestmark_docker
def test_present_with_pinned_id_skips_build_even_without_tar(canon):
    _, ref, _, _, _ = canon
    built, logs = [], []
    assert VP.cmd_local(images=[("fx", ref)], build=built.append, log=logs.append) == 0 and built == []


@pytest.mark.docker
@pytestmark_docker
def test_no_tar_builds_and_reproducible_build_passes(canon):
    repo, ref, iid, out, _ = canon
    _rmi(repo)
    built, logs = [], []

    def build(name):                    # build "tai lap duoc": dung lai dung image chuan
        built.append(name)
        subprocess.run(["docker", "load", "-i", str(out / "fx.tar")], check=True, capture_output=True)
    assert VP.cmd_local(images=[("fx", ref)], build=build, log=logs.append) == 0
    assert built == ["fx"] and "fx: built (ID khop ghim)" in logs


@pytest.mark.docker
@pytestmark_docker
def test_no_tar_build_with_other_id_stops(canon):
    repo, ref, iid, _, tmp = canon
    _rmi(repo)
    logs = []
    rc = VP.cmd_local(images=[("fx", ref)], build=lambda n: _build(tmp, repo, "khac " + repo), log=logs.append)
    assert rc == 1 and any(x.startswith("DUNG: fx: build xong nhung ID") for x in logs)


@pytest.mark.docker
@pytestmark_docker
def test_tar_with_other_id_stops_without_building(canon):
    repo, ref, iid, out, tmp = canon
    # ban "chuan" sai: tar cua image KHAC nhung manifest khai cho ref ghim
    _rmi(repo)
    _build(tmp, repo, "sai " + repo)
    subprocess.run(["docker", "save", "-o", str(out / "fx.tar"), f"{repo}:1"], check=True, capture_output=True)
    man = json.loads((out / VP.CANON_MANIFEST).read_text())
    man["images"]["fx"]["sha256"] = VP.sha256_file(str(out / "fx.tar"))
    (out / VP.CANON_MANIFEST).write_text(json.dumps(man))
    built, logs = [], []
    rc = VP.cmd_local(load_dir=str(out), images=[("fx", ref)], build=built.append, log=logs.append)
    assert rc == 1 and built == [] and any("!= ghim" in x and x.startswith("DUNG: fx") for x in logs)


@pytest.mark.docker
@pytestmark_docker
def test_tampered_tar_sha_stops_before_loading(canon):
    _, ref, _, out, _ = canon
    with open(out / "fx.tar", "ab") as fh:
        fh.write(b"\0")
    logs = []
    assert VP.cmd_local(load_dir=str(out), images=[("fx", ref)], build=lambda n: None, log=logs.append) == 1
    assert any("sha256 fx.tar lech" in x for x in logs) and not any(x.startswith("loaded") for x in logs)


@pytest.mark.docker
@pytestmark_docker
def test_export_stops_when_pinned_id_missing(canon, tmp_path):
    repo, _, _, _, _ = canon
    rc, man = EC.export(str(tmp_path / "o2"), images=[("fx", f"{repo}:1@sha256:" + "0" * 64)], log=lambda *a: None)
    assert rc == 1 and man is None and not (tmp_path / "o2" / VP.CANON_MANIFEST).exists()


SHELLCHECK = "koalaman/shellcheck@sha256:c9a9cafadb136460fb5a362f6d111427486be1762adb3493d80a56a53c1cc00f"


def _has_image(ref):
    try:
        return subprocess.run(["docker", "image", "inspect", ref], capture_output=True).returncode == 0
    except OSError:
        return False


@pytest.mark.docker
@pytest.mark.skipif(not _has_image(SHELLCHECK), reason="chua co image shellcheck ghim (khong tu keo trong test)")
def test_bootstrap_passes_shellcheck():
    src = open(os.path.join(ROOT, "scripts", "bootstrap_vm.sh"), "rb").read().replace(b"\r\n", b"\n")
    r = subprocess.run(["docker", "run", "--rm", "-i", SHELLCHECK, "-s", "bash", "-"], input=src, capture_output=True)
    assert r.returncode == 0, r.stdout.decode()


def test_bootstrap_help_and_defaults():
    src = open(os.path.join(ROOT, "scripts", "bootstrap_vm.sh"), encoding="utf-8").read()
    assert '-h|--help) usage; exit 0' in src and ': "${RECON_DATA_DIR:=$HOME/recon-data}"' in src
    assert "/data/recon" not in src
    i_store, i_load = src.index("vm_prereq.py store"), src.index("vm_prereq.py local --load")
    assert src.index('uname -m') < i_store < i_load                               # kiem kho TRUOC khi nap/build
