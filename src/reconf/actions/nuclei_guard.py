"""Chot an toan chung cho MOI lenh Nuclei (adapter baseline, runner thu vien P4, fixture/audit).

1) -ni (no-interactsh) bat buoc: Nuclei mac dinh dang ky voi may chu interactsh cong cong (oast.*) -> goi tin ra
   Internet tu lab. Cam luon cac co tro toi may chu interactsh rieng.
2) Allowlist template ghim hash: thu muc mount vao /templates chi duoc chua dung cac file co trong allowlist voi
   sha256 khop. File la / lech hash / thu muc con -> tu choi TRUOC khi khoi dong container (Nuclei nap de quy -t).
"""
import hashlib
import json
import os

NI_FLAGS = frozenset({"-ni", "-no-interactsh"})
INTERACTSH_FLAGS = frozenset({"-iserver", "-interactsh-server", "-itoken", "-interactsh-token",
                              "-interactions-cache-size", "-interactions-eviction", "-interactions-poll-duration",
                              "-interactions-cooldown-period"})


class NucleiSafetyError(ValueError):
    pass


def assert_nuclei_safe(cmd):
    """Raise neu lenh Nuclei thieu -ni hoac co co interactsh. Goi o moi builder lenh Nuclei."""
    flags = {a.split("=", 1)[0].lower() for a in cmd if a.startswith("-")}
    if not flags & NI_FLAGS:
        raise NucleiSafetyError("lenh Nuclei thieu -ni (no-interactsh)")
    bad = sorted(flags & INTERACTSH_FLAGS)
    if bad:
        raise NucleiSafetyError(f"co interactsh bi cam: {bad}")
    return cmd


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 16), b""):
            h.update(b)
    return h.hexdigest()


def sha256_lf(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


def verify_templates(tdir, allowed):
    """allowed: {ten file: sha256}. Moi muc trong tdir phai la file thuong co ten trong allowed va sha256 khop.
    Tra danh sach ten file da kiem (sap xep). Thu muc rong -> tu choi (Nuclei se nap mac dinh)."""
    names = sorted(os.listdir(tdir))
    if not names:
        raise NucleiSafetyError(f"thu muc template rong: {tdir}")
    for n in names:
        p = os.path.join(tdir, n)
        if not os.path.isfile(p) or os.path.islink(p):
            raise NucleiSafetyError(f"muc khong phai file thuong trong thu muc template: {n}")
        if n not in allowed:
            raise NucleiSafetyError(f"template ngoai allowlist: {n}")
        got = sha256_lf(p)              # noi dung LF: cung hash tren checkout CRLF (Windows) va LF (Linux)
        if got != allowed[n]:
            raise NucleiSafetyError(f"template lech sha256 allowlist: {n} {got[:12]} != {allowed[n][:12]}")
    return names


def load_allowlist(path):
    """Allowlist dang {"templates": {ten file: sha256}} (baseline) -> (allowed, sha256 cua file allowlist)."""
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    return dict(doc["templates"]), sha256_file(path)
