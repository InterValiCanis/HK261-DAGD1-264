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
