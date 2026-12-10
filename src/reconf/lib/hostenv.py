"""Moi truong may chu (Windows dev / Linux VM): thu muc du lieu, cache, chot dia, RAM, nhi phan ngoai.

Bien moi truong:
  RECON_DATA_DIR   goc du lieu lon (cache, wordlist). Mac dinh: Windows "D:/" (chinh sach cu: cache tren D:),
                   Linux "~/recon-data".
  RANGE_LAB_CACHE  ghi de rieng thu muc cache (tuong thich cu). Mac dinh <RECON_DATA_DIR>/lab-cache.
  RECON_MACHINE_ID ten may trong hang doi/ket qua (mac dinh hostname).

Chot dia: "o C: duoi 6 GB thi DUNG" -> tren Windows la C:\\ (Docker Desktop + WSL nam tren C:) va o chua output;
tren Linux la docker data-root (image/container/volume) va RECON_DATA_DIR + thu muc build cua repo.
Chinh sach luu tru (c) "output run phai nam tren D:" chi ap tren Windows (required_drive() = None tren Linux).
"""
import os, platform, shutil, socket, subprocess

IS_WIN = os.name == "nt"
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
WIN_TOOL_DIRS = (r"C:\msys64\ucrt64\bin", r"C:\msys64\usr\bin", r"C:\Program Files\Git\usr\bin")


def data_dir():
    d = os.environ.get("RECON_DATA_DIR")
    if d:
        return d
    return "D:/" if IS_WIN else os.path.expanduser("~/recon-data")


def lab_cache():
    return os.environ.get("RANGE_LAB_CACHE") or os.path.join(data_dir(), "lab-cache").replace("\\", "/")


def machine_id():
    return os.environ.get("RECON_MACHINE_ID") or socket.gethostname().split(".")[0].lower()


def required_drive():
    """Chinh sach (c) cho output run: o D: tren Windows; Linux khong co khai niem o -> None (bo qua)."""
    return "D:" if IS_WIN else None


def find_tool(name):
    """Nhi phan ngoai (zstd, openssl): PATH truoc; Windows them MSYS/Git-for-Windows. Khong thay -> None."""
    p = shutil.which(name)
    if p or not IS_WIN:
        return p
    for d in WIN_TOOL_DIRS:
        c = os.path.join(d, name + ".exe")
        if os.path.isfile(c):
            return c
    return None


def _existing(path):
    p = os.path.abspath(path)
    while not os.path.exists(p) and os.path.dirname(p) != p:
        p = os.path.dirname(p)
    return p


def free_gb(path):
    return round(shutil.disk_usage(_existing(path)).free / 2 ** 30, 2)


def docker_root(run=subprocess.run):
    try:
        r = run(["docker", "info", "-f", "{{.DockerRootDir}}"], capture_output=True, text=True, timeout=20)
        d = r.stdout.strip()
        return d or None
    except (OSError, subprocess.SubprocessError):
        return None


def guard_paths():
    """{nhan: duong dan} can chot dung luong."""
    if IS_WIN:
        return {"C": "C:\\", "data": data_dir(), "repo": ROOT}
    return {"docker": docker_root() or "/var/lib/docker", "data": data_dir(), "repo": ROOT}


def free_guard_gb(paths=None):
    """Dung luong trong NHO NHAT tren cac o can chot (GB)."""
    return min(free_gb(p) for p in (paths or guard_paths()).values())


def free_ram_gb():
    """RAM kha dung cua may chu (Linux MemAvailable; Windows ullAvailPhys). Khong do duoc -> None."""
    if os.path.exists("/proc/meminfo"):
        for ln in open("/proc/meminfo", encoding="ascii", errors="replace"):
            if ln.startswith("MemAvailable:"):
                return round(int(ln.split()[1]) / 2 ** 20, 2)
    if IS_WIN:
        import ctypes

        class MS(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        s = MS()
        s.dwLength = ctypes.sizeof(MS)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)):
            return round(s.ullAvailPhys / 2 ** 30, 2)
    return None


def profile():
    """Mo ta may cho machine_profile.json / compare_runs."""
    total = None
    if os.path.exists("/proc/meminfo"):
        for ln in open("/proc/meminfo", encoding="ascii", errors="replace"):
            if ln.startswith("MemTotal:"):
                total = round(int(ln.split()[1]) / 2 ** 20, 2)
    return {"machine_id": machine_id(), "os": platform.system(), "release": platform.release(),
            "python": platform.python_version(), "cpus": os.cpu_count(), "ram_total_gb": total,
            "ram_avail_gb": free_ram_gb(), "data_dir": data_dir(), "lab_cache": lab_cache(),
            "free_guard_gb": {k: free_gb(p) for k, p in guard_paths().items()}}


# ---------------------------------------------------------------- quyen so huu file cua container tren bind mount
# Linux: container chay root ghi vao bind mount -> file/thu muc thuoc root tren may chu; script may chu (user thuong) mo
# lai de GHI DE hoac XOA cay thu muc -> PermissionError (Docker Desktop tren Windows bo qua uid nen khong lo). Mot cach
# cho moi cho: container KHONG can dac quyen chay --user <uid>:<gid> cua may chu (user_args); container bat buoc root
# (sniffer, cam bien trong compose) -> truoc khi may chu xoa/ghi de: reclaim() (chown -R qua mot container root).
def host_ids():
    """(uid, gid) cua may chu tren POSIX khi KHONG phai root; None tren Windows hoac khi chay bang root."""
    if os.name != "posix" or not hasattr(os, "getuid") or os.getuid() == 0:
        return None
    return os.getuid(), os.getgid()


def user_args():
    """['--user', 'uid:gid'] cho docker run cua container khong can dac quyen (POSIX); [] neu khong can."""
    ids = host_ids()
    return ["--user", f"{ids[0]}:{ids[1]}"] if ids else []


def reclaim(path, image=None, run=None):
    """chown -R <uid>:<gid> `path` bang mot container root (file do container root tao tren bind mount). No-op neu khong
    can (Windows / root / khong ton tai). Tra True neu da chay."""
    ids = host_ids()
    if not ids or not os.path.exists(path):
        return False
    if image is None:
        from reconf.lib.runner import PYIMG as image
    import subprocess
    run = run or (lambda a: subprocess.run(a, capture_output=True, text=True))
    r = run(["docker", "run", "--rm", "--network", "none", "-v", os.path.abspath(path) + ":/d", image,
             "chown", "-R", f"{ids[0]}:{ids[1]}", "/d"])
    if getattr(r, "returncode", 0) != 0:
        raise PermissionError(f"reclaim {path}: {getattr(r, 'stderr', '')}")
    return True


def safe_rmtree(path, reclaim_fn=None):
    """Xoa cay thu muc; gap PermissionError (file/thu muc con thuoc root do container tao) -> reclaim roi xoa lai."""
    import shutil
    if not os.path.exists(path):
        return
    try:
        shutil.rmtree(path)
    except PermissionError:
        (reclaim_fn or reclaim)(path)
        shutil.rmtree(path)


def replace_file(path, data, mode="w"):
    """Ghi de `path` qua file tam cung thu muc + os.replace: chi can quyen ghi THU MUC, khong can quyen tren file cu
    (vd file do container root tao) - khong bao gio mo lai file cua container de ghi."""
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, mode, **({"encoding": "utf-8"} if "b" not in mode else {})) as fh:
        fh.write(data)
    os.replace(tmp, path)


# ---------------------------------------------------------------- du lieu RIENG cua may (khong vao file git theo doi)
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
LEGACY_ANCHORS = os.path.join(REPO_ROOT, "anchors", "audit_anchors.jsonl")     # git theo doi: chi DOC (dong cu)


def anchor_path(mid=None, root=REPO_ROOT):
    """File neo AuditLog cua may: anchors/<machine_id>.jsonl (gitignore; append-only, khong bao gio xoa/ghi de)."""
    return os.path.join(root, "anchors", f"{mid or machine_id()}.jsonl")


def anchor_read_paths(root=REPO_ROOT):
    """Neo cu duoc git theo doi (doc them khi kiem verify_with_anchor)."""
    return [os.path.join(root, "anchors", "audit_anchors.jsonl")]


def machine_dir(mid=None, root=REPO_ROOT):
    """exports/machine/<machine_id>/ (gitignore): ket qua rieng cua may (canary_check, ...), dong goi vao results/*."""
    return os.path.join(root, "exports", "machine", mid or machine_id())
