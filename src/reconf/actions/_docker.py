import subprocess, time, uuid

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
