import subprocess, time, uuid

# Co lam httpx/nuclei theo redirect (ke ca cung host). Adapter HTTP KHONG duoc theo redirect:
# Location chi duoc ghi lai thanh ung vien; truy cap no phai la action moi qua Gateway.authorize().
REDIRECT_FLAGS = frozenset({"-fr", "-follow-redirects", "-fhr", "-follow-host-redirects",
                            "-maxr", "-max-redirects", "-mr"})

class RedirectFlagError(ValueError):
    pass

def assert_no_redirect(cmd):
    """Raise neu lenh chua co theo-redirect (ke ca dang -flag=value). Goi trong moi builder lenh HTTP."""
    bad = sorted({a.split("=", 1)[0] for a in cmd if a.split("=", 1)[0].lower() in REDIRECT_FLAGS})
    if bad:
        raise RedirectFlagError(f"co theo-redirect bi cam: {bad}")
    return cmd

def run_tool(cmd, timeout_s, input=None):
    """cmd bat dau bang ["docker","run",...]. Tra (stdout, wall_ms, outcome); outcome in ok|timeout|error.
    Timeout -> xoa container (tranh container mo coi tiep tuc gui traffic vao cua so do action sau)."""
    name = "reconf-" + uuid.uuid4().hex[:12]
    cmd = cmd[:2] + ["--name", name] + cmd[2:]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, input=input, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        wall_ms = int((time.perf_counter() - t0) * 1000)
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=30)
        return "", wall_ms, "timeout"
    wall_ms = int((time.perf_counter() - t0) * 1000)
    if proc.returncode != 0:
        return "", wall_ms, "error"
    return proc.stdout, wall_ms, "ok"

def bump(d, k, n=1):
    if n: d[k] = d.get(k, 0) + n
