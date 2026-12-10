"""Chon test theo tang (pytest.ini). Duoi pytest-xdist (-n), test @serial bi bo chon va phai chay rieng: -m serial.
Bao ve: test KHONG duoc ghi de file duoc git theo doi (calibrate.py tu choi chay khi cay git ban). Dau phien ghi
nhan noi dung cac file duoc theo dong dang khac HEAD; cuoi phien file duoc theo doi nao doi (moi ban hoac doi noi dung)
-> phien THAT BAI va in ten file. Tat: PYTEST_ALLOW_TRACKED_WRITES=1 (khong dung cho tang 2/3)."""
import hashlib
import os
import subprocess

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _dirty(root=_ROOT):
    """{duong dan: sha256 noi dung} cua file duoc theo doi khac HEAD; None neu khong phai repo git."""
    try:
        r = subprocess.run(["git", "-C", root, "status", "--porcelain=v1", "--untracked-files=no", "-z"],
                           capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    out = {}
    for ent in r.stdout.decode("utf-8", "replace").split("\0"):
        if len(ent) < 4:
            continue
        path = ent[3:]
        fp = os.path.join(root, path)
        out[path] = hashlib.sha256(open(fp, "rb").read()).hexdigest() if os.path.isfile(fp) else None
    return out


def _is_worker(config):
    return hasattr(config, "workerinput")


def pytest_sessionstart(session):
    if not _is_worker(session.config):
        session.config._tracked_before = _dirty()


def pytest_sessionfinish(session, exitstatus):
    cfg = session.config
    before = getattr(cfg, "_tracked_before", None)
    if _is_worker(cfg) or before is None or os.environ.get("PYTEST_ALLOW_TRACKED_WRITES") == "1":
        return
    after = _dirty() or {}
    changed = sorted(p for p, h in after.items() if before.get(p, "-") != h)
    if changed:
        cfg._tracked_changed = changed
        session.exitstatus = 1


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    changed = getattr(config, "_tracked_changed", None)
    if changed:
        terminalreporter.write_line("LOI: test da ghi de file duoc git theo doi: " + ", ".join(changed), red=True)

def pytest_collection_modifyitems(config, items):
    n = getattr(config.option, "numprocesses", None)
    if not n:
        return
    if "serial" in (config.option.markexpr or "") and "not serial" not in (config.option.markexpr or ""):
        return
    keep, drop = [], []
    for it in items:
        (drop if it.get_closest_marker("serial") else keep).append(it)
    if drop:
        config.hook.pytest_deselected(items=drop)
        items[:] = keep
