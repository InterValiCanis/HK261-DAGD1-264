"""Fixture Grafana (P4: 180 MB -> 2,42 GB khi chay Nuclei o t01-s1). Mang Docker INTERNAL rieng (p4fx_*), Grafana
dung digest + env cua build/t01-s1 (mat khau admin moi, khong dang nhap), Nuclei dung digest + co + allowlist cua run.

    python scripts/p4_grafana_fixture.py replay        # lap lai dung 4 buoc Nuclei cua run, do bo nho sau moi buoc
    python scripts/p4_grafana_fixture.py bisect GROUP  # chia doi tap template cua GROUP tren Grafana SACH moi lan
    python scripts/p4_grafana_fixture.py single GROUP ID [ID...]   # tung template, Grafana sach

Do: docker stats MemUsage (nhu sampler cua run) + VmRSS cua tien trinh grafana (/proc/<pid>/status).
Ket qua: exports/p4/diag/grafana_fixture.json (noi them). Don sach container/mang p4fx_* khi ket thuc.
"""
import json, os, re, secrets, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.actions import nuclei_guard as NG  # noqa: E402
from reconf.lib import resources as RS, runner as RN, storage as ST  # noqa: E402

NET, GF, PROBE = "p4fx_net", "p4fx_grafana", "p4fx_probe"
SUBNET, GF_IP = "10.99.0.0/24", "10.99.0.10"
NAME = "metrics.example.lab"
OUT = os.path.join(ROOT, "exports", "p4", "diag", "grafana_fixture.json")
NUCLEI_FLAGS = ["-dr", "-ni", "-retries", "0", "-duc", "-jsonl", "-silent", "-nc", "-timeout", "5", "-no-mhe"]
SRC_VARIANT = os.environ.get("P4FX_VARIANT", "t01-s1")


def rate_flags(rate):
    return ["-rl", str(rate), "-c", "1", "-bs", "1"] if rate else []


def sh(a, check=False, **kw):
    return subprocess.run(a, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check, **kw)


def svc():
    import yaml
    d = yaml.safe_load(open(os.path.join(ROOT, "build", SRC_VARIANT, "docker-compose.yml"), encoding="utf-8"))
    return d["services"]["v2_metrics"]


def _mib(s):
    m = re.match(r"([\d.]+)\s*([A-Za-z]+)", s.strip())
    return round(float(m.group(1)) * {"B": 2 ** -20, "KiB": 2 ** -10, "MiB": 1, "GiB": 1024}[m.group(2)], 1) if m else None


def mem():
    st = sh(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", GF]).stdout.split("/")[0]
    rss = sh(["docker", "exec", GF, "sh", "-c", "grep VmRSS /proc/$(pgrep -o grafana)/status"]).stdout.split()
    return {"stats_mib": _mib(st), "rss_mib": round(int(rss[1]) / 1024, 1) if len(rss) > 1 else None}


def up():
    down()
    s = svc()
    env = dict(s["environment"], GF_SECURITY_ADMIN_PASSWORD=secrets.token_urlsafe(16))
    sh(["docker", "network", "create", "--internal", "--subnet", SUBNET, NET], check=True)
    sh(["docker", "run", "-d", "--name", GF, "--network", NET, "--ip", GF_IP, "--network-alias", NAME,
        "--ulimit", "core=1"] + sum((["-e", f"{k}={v}"] for k, v in env.items()), []) + [s["image"]], check=True)
    sh(["docker", "run", "-d", "--name", PROBE, "--network", NET, RN.PYIMG, "sleep", "infinity"], check=True)
    code = ("import urllib.request,sys\ntry:\n urllib.request.urlopen('http://%s:3000/api/health',timeout=2);print(1)\n"
            "except Exception as e: print(0)" % GF_IP)
    t0 = time.monotonic()
    while time.monotonic() - t0 < 180:
        if sh(["docker", "exec", PROBE, "python", "-c", code]).stdout.strip() == "1":
            time.sleep(10)                     # on dinh sau khoi dong (migration xong)
            return round(time.monotonic() - t0, 1)
        time.sleep(2)
    raise RuntimeError("grafana khong healthy")


def down():
    sh(["docker", "rm", "-f", GF, PROBE])
    sh(["docker", "network", "rm", NET])


def nuclei(url, tdir, rate=None):
    NG.verify_templates(tdir, RS.nuclei_allowed_all())
    cmd = NG.assert_nuclei_safe(["docker", "run", "--rm", "--network", NET, "-v", tdir + ":/templates:ro",
                                 RN.NUCLEI_IMAGE, "-u", url, "-t", "/templates/"] + NUCLEI_FLAGS + rate_flags(rate))
    t0 = time.monotonic()
    r = sh(cmd, timeout=1800)
    return {"rc": r.returncode, "findings": len([x for x in r.stdout.splitlines() if x.startswith("{")]),
            "s": round(time.monotonic() - t0, 1)}


def subset_dir(group, ids):
    d = tempfile.mkdtemp(prefix="p4fx_", dir=os.environ.get("RANGE_LAB_CACHE", "D:/lab-cache"))
    for i in ids:
        shutil.copy(os.path.join(RS.NUCLEI_ALLOW_DIR, group, i + ".yaml"), d)
    return d


def group_ids(group):
    return sorted(f[:-5] for f in os.listdir(os.path.join(RS.NUCLEI_ALLOW_DIR, group)) if f.endswith(".yaml"))


def trial(group, ids, settle=20):
    """Grafana SACH -> chay tap template (URL IP roi URL ten, nhu run) -> delta bo nho."""
    boot = up()
    m0 = mem()
    d = subset_dir(group, ids)
    try:
        n = [nuclei(f"http://{GF_IP}:3000", d), nuclei(f"http://{NAME}:3000", d)]
    finally:
        shutil.rmtree(d, ignore_errors=True)
    time.sleep(settle)
    m1 = mem()
    down()
    return {"group": group, "n_templates": len(ids), "boot_s": boot, "before": m0, "after": m1, "nuclei": n,
            "delta_stats_mib": round((m1["stats_mib"] or 0) - (m0["stats_mib"] or 0), 1),
            "delta_rss_mib": round((m1["rss_mib"] or 0) - (m0["rss_mib"] or 0), 1)}


def save(rec):
    old = json.load(open(OUT, encoding="utf-8")) if os.path.exists(OUT) else []
    ST.write_json_atomic(OUT, old + [dict(rec, at=time.strftime("%Y-%m-%dT%H:%M:%S"))])


def replay():
    """Dung 4 buoc cua run: tech(IP), tech(ten), exposure(IP), exposure(ten); do sau moi buoc."""
    boot = up()
    steps = [{"step": "baseline", **mem()}]
    try:
        for g in ("tech", "exposure"):
            d = os.path.join(RS.NUCLEI_ALLOW_DIR, g)
            for url in (f"http://{GF_IP}:3000", f"http://{NAME}:3000"):
                n = nuclei(url, d)
                time.sleep(20)
                steps.append({"step": f"{g} {url}", "nuclei": n, **mem()})
                print(steps[-1], flush=True)
    finally:
        down()
    rec = {"kind": "replay", "boot_s": boot, "steps": steps}
    save(rec)
    return rec


def bisect(group, ids=None, thresh=300, depth=0, trail=None):
    """Chia doi: giu nua co delta lon (> thresh MiB). Neu ca hai nua deu nho ma tong lon -> tang do tich luy."""
    ids = ids or group_ids(group)
    trail = trail if trail is not None else []
    if len(ids) == 1:
        t = trial(group, ids)
        trail.append({"ids": ids, **t})
        return ids, trail
    a, b = ids[:len(ids) // 2], ids[len(ids) // 2:]
    ta, tb = trial(group, a), trial(group, b)
    trail += [{"ids_n": len(a), "first": a[0], "last": a[-1], **ta}, {"ids_n": len(b), "first": b[0], "last": b[-1], **tb}]
    print(depth, len(a), ta["delta_stats_mib"], len(b), tb["delta_stats_mib"], flush=True)
    hits = [x for x, t in ((a, ta), (b, tb)) if t["delta_stats_mib"] > thresh]
    if len(hits) != 1:
        return ids, trail                     # khong tach duoc ve mot nua (tich luy hoac ca hai) -> dung, bao tap
    return bisect(group, hits[0], thresh, depth + 1, trail)


def replay_t04(rate=40):
    """t04-s1: Grafana la server mac dinh cong 443 cua nginx -> 12 lan Nuclei (6 origin https:443 x tech, roi x
    exposure, dung thu tu run) roi vao Grafana. Phat lai 12 lan vao Grafana SACH o -rl rate, do sau moi lan."""
    boot = up()
    steps = [{"step": "baseline", **mem()}]
    try:
        for g in ("tech", "exposure"):
            d = os.path.join(RS.NUCLEI_ALLOW_DIR, g)
            for k in range(6):
                n = nuclei(f"http://{NAME}:3000", d, rate)
                steps.append({"step": f"{g} #{k + 1}", "nuclei": n, **mem()})
                print(steps[-1], flush=True)
        time.sleep(30)
        steps.append({"step": "idle 30s", **mem()})
    finally:
        down()
    rec = {"kind": "replay_t04", "source": SRC_VARIANT, "rate": rate, "boot_s": boot, "steps": steps}
    save(rec)
    return rec


def main():
    cmd = sys.argv[1]
    try:
        if cmd == "t04":
            print(json.dumps(replay_t04(int(sys.argv[2]) if len(sys.argv) > 2 else 40), indent=1)[-1500:])
        elif cmd == "replay":
            print(json.dumps(replay(), indent=1))
        elif cmd == "bisect":
            ids, trail = bisect(sys.argv[2])
            rec = {"kind": "bisect", "group": sys.argv[2], "result_ids": ids, "trail": trail}
            save(rec)
            print(json.dumps({"result_ids": ids[:20], "n": len(ids)}))
        elif cmd == "single":
            for i in sys.argv[3:]:
                t = trial(sys.argv[2], [i])
                save({"kind": "single", "id": i, **t})
                print(i, t["delta_stats_mib"], t["delta_rss_mib"], flush=True)
    finally:
        down()


if __name__ == "__main__":
    main()
