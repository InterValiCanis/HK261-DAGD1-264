"""Chinh sach luu tru output run (P4 can thiep muc 0) + ghi file nguyen tu.

(a) Ban ghi bat goi cua sniffer (attack/bridge_events.log - thay cho pcap): dem xong thi XOA, chi giu so dem theo
    loai su kien + sha256 trong run_manifest.json.
(b) Nen access log proxy, log Zeek, eve.json/fast.log/stats.log cua Suricata bang zstd ngay khi run ket thuc.
(c) Windows: output run phai nam tren D: (khong trong ext4 cua WSL, khong tren C:). Linux: khong ap (hostenv).
(d) run_manifest.json: sha256, kich thuoc, mtime tung file + kich thuoc truoc/sau.
"""
import fnmatch
import hashlib
import json
import os
import shutil
import subprocess
import time
from collections import Counter

from reconf.lib import hostenv as HE

MANIFEST = "run_manifest.json"
SNIFFER_EVENTS = os.path.join("attack", "bridge_events.log")
COMPRESS_GLOBS = ["logs/*/*.log", "logs/*.log", "zeek/logs/*.log", "suricata/logs/eve.json",
                  "suricata/logs/fast.log", "suricata/logs/stats.log"]
ZSTD_LEVEL = 6
REQUIRED_DRIVE = HE.required_drive()          # "D:" tren Windows, None tren Linux


# ---------------------------------------------------------------- ghi nguyen tu
def write_json_atomic(path, obj, **kw):
    """Ghi JSON qua file tam cung thu muc + os.replace: khong bao gio de lai file rong/do dang."""
    kw.setdefault("indent", 1)
    kw.setdefault("default", list)
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:      # LF moi he dieu hanh (hash/diff on dinh)
        json.dump(obj, fh, **kw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def write_text_atomic(path, text):
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


# ---------------------------------------------------------------- zstd
def zstd_bin():
    z = HE.find_tool("zstd")
    if not z:
        raise RuntimeError("khong tim thay zstd")
    return z


def read_text(path):
    """Doc log du da nen (.zst) hay chua: tra noi dung text. Uu tien ban goc neu con."""
    if os.path.exists(path):
        return open(path, encoding="utf-8", errors="replace").read()
    if os.path.exists(path + ".zst"):
        with open(path + ".zst", "rb") as fh:           # qua stdin: zstd (msys) khong mo duoc duong dan Unicode
            out = subprocess.run([zstd_bin(), "-dcq"], stdin=fh, capture_output=True, check=True).stdout
        return out.decode("utf-8", "replace")
    raise FileNotFoundError(path)


def read_lines(path):
    return read_text(path).splitlines()


# ---------------------------------------------------------------- tien ich
def sha256_file(path, buf=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(buf), b""):
            h.update(b)
    return h.hexdigest()


def dir_bytes(root):
    return sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(root) for f in fs)


def _rel(root, p):
    return os.path.relpath(p, root).replace("\\", "/")


def _matches(rel):
    return any(fnmatch.fnmatch(rel, g) for g in COMPRESS_GLOBS)


def check_drive(path, drive=REQUIRED_DRIVE):
    if not drive:                                # Linux: khong co o dia -> khong ap chinh sach (c)
        return None
    d = os.path.splitdrive(os.path.abspath(path))[0].upper()
    if d != drive.upper():
        raise RuntimeError(f"output run phai o {drive} (chinh sach c), dang o {d or path}")
    return d


# ---------------------------------------------------------------- chinh sach
def sniffer_summary(path):
    """Dem su kien sniffer theo loai (S=SYN, H=HTTP ro, D=DNS, M=moc) - thu duy nhat can giu."""
    c = Counter()
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            t = ln.split(" ", 1)[0].strip()
            if t:
                c[t] += 1
    return dict(sorted(c.items()))


def sniffer_drops(path):
    """So goi kernel rot cua socket sniffer (dong '# drops N' cong don sau moi moc). Sniffer cu khong ghi -> None."""
    last = None
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            if ln.startswith("# drops "):
                last = int(ln.split()[2])
    return last


def sniffer_rate(path):
    """Bieu do don vi/giay (phia mang) + max cua so truot 1 s cua CA run, nguon dau thoi gian (kernel/user/khong)."""
    from reconf.lib import ratecheck as RC
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    src = "kernel" if "# ts kernel" in lines and "# ts user" not in lines else (
        "user" if any(ln.startswith(("S ", "H ", "D ")) and len(ln.split()) >= 3 for ln in lines) else "none")
    ps = RC.per_second(lines)
    steps = RC.clock_steps(lines)
    return {"ts_source": src, "max_1s_sliding": RC.max_1s(lines), "per_second": ps,
            "max_per_second_bin": max(ps["units"]) if ps["units"] else None,
            "clock_corrected": bool(RC.clock_samples(lines)), "clock_steps": steps,
            # buoc nhay dong ho thuc: recall/tran van hop le; DAU VET (Suricata/Zeek dong ho thuc) KHONG hop le
            "footprint_valid": not steps}


def finalize_run(out, extra=None, drive=REQUIRED_DRIVE, level=ZSTD_LEVEL):
    """Ap dung (a)-(d) cho thu muc output run `out` (goi SAU khi compose down: log da dong). Idempotent."""
    t0 = time.time()
    check_drive(out, drive)
    before = dir_bytes(out)
    old = {}
    mp = os.path.join(out, MANIFEST)
    if os.path.exists(mp):
        old = json.load(open(mp, encoding="utf-8"))
    man = {"schema": "range-v2/run_manifest/1", "out": os.path.abspath(out), "drive": drive,
           "policy": ["a: sniffer events -> counts+sha256, file deleted", "b: logs zstd -%d" % level,
                      "c: output on %s" % drive, "d: per-file sha256/size/mtime"],
           "sniffer": old.get("sniffer"), "rate_net": old.get("rate_net"), "compressed": dict(old.get("compressed") or {}),
           "bytes_before_first_finalize": old.get("bytes_before_first_finalize", before)}
    # (a)
    sp = os.path.join(out, SNIFFER_EVENTS)
    if os.path.exists(sp):
        man["sniffer"] = {"file": SNIFFER_EVENTS.replace("\\", "/"), "sha256": sha256_file(sp),
                          "bytes": os.path.getsize(sp), "counts": sniffer_summary(sp), "kernel_drops": sniffer_drops(sp),
                          "deleted": True}
        man["rate_net"] = sniffer_rate(sp)       # bieu do theo giay giu lai thay cho file su kien (khong giu pcap)
        man["clock_steps"] = man["rate_net"]["clock_steps"]
        man["footprint_valid"] = man["rate_net"]["footprint_valid"]
        os.remove(sp)
    # (b)
    z = zstd_bin()
    for d, _, fs in os.walk(out):
        for f in fs:
            p = os.path.join(d, f)
            rel = _rel(out, p)
            if f.endswith(".zst") or not _matches(rel):
                continue
            orig = {"sha256": sha256_file(p), "bytes": os.path.getsize(p)}
            with open(p, "rb") as src, open(p + ".zst.tmp", "wb") as dst:   # stdin/stdout: tranh loi duong dan Unicode
                subprocess.run([z, "-q", f"-{level}", "-T0", "-c"], stdin=src, stdout=dst, check=True)
            os.replace(p + ".zst.tmp", p + ".zst")
            os.remove(p)
            man["compressed"][rel] = dict(orig, zst_bytes=os.path.getsize(p + ".zst"))
    # (d)
    files = {}
    for d, _, fs in os.walk(out):
        for f in sorted(fs):
            p = os.path.join(d, f)
            rel = _rel(out, p)
            if rel == MANIFEST or ".tmp-" in f:
                continue
            st = os.stat(p)
            files[rel] = {"sha256": sha256_file(p), "bytes": st.st_size,
                          "mtime": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(st.st_mtime))}
    man["files"] = files
    man["bytes_after"] = sum(v["bytes"] for v in files.values())
    man["bytes_before_this_finalize"] = before
    man["finalized_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    man["finalize_s"] = round(time.time() - t0, 1)
    if extra:
        man.update(extra)
    write_json_atomic(mp, man)
    return {"bytes_before": before, "bytes_after": man["bytes_after"], "n_files": len(files),
            "sniffer_deleted": bool(man["sniffer"]), "compressed": len(man["compressed"])}
