"""Kiem khoi 2 khe CUNG LUC tren Docker (P4 muc 4): topology nho nhat, khong tan cong, khong GT.

    python scripts/p4_slot_smoke.py [--slots 1,2]

Moi khe: compose up (mode ceiling) + prober cua khe -> (a) prober toi duoc endpoint cua KHE MINH (qua DNS khe minh),
(b) KHONG toi duoc IP proxy cua khe kia (mang internal tach bridge), (c) khong co default route, (d) khong publish
cong; sau do down ca hai -> khong con container/mang/volume cua khe nao. Ket qua: exports/p4/diag/slot_smoke.json.
"""
import json, os, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from v2 import generate as gen  # noqa: E402
from reconf.lib import hostenv as HE  # noqa: E402
from reconf.lib.slot import Slot  # noqa: E402
from reconf.lib import runner as RN, storage as ST  # noqa: E402
import pilot_v2 as PV  # noqa: E402
import p4_run  # noqa: E402

DEV = [(t, s) for t in ("t01", "t02", "t03", "t04") for s in (1, 2)]


def sh(a, check=False):
    return PV.sh(a, check=check)


def smallest():
    return min(DEV, key=lambda p: len(gen.resolve(*p)["hosts"]) + len(gen.resolve(*p)["sidecars"]))


def tcp(prober, ip, port):
    code = f"import socket;s=socket.socket();s.settimeout(3);print(s.connect_ex(('{ip}',{port})))"
    r = sh(["docker", "exec", prober, "python", "-c", code])
    return r.stdout.strip()


def main():
    argv = sys.argv[1:]
    ks = [int(x) for x in (argv[argv.index("--slots") + 1] if "--slots" in argv else "1,2").split(",")]
    t, s = smallest()
    res = {"variant": f"{t}-s{s}", "slots": ks, "per_slot": {}, "cross": {}}
    builds = {}
    try:
        for k in ks:
            sl = Slot(k)
            out, m, h = gen.build(t, s, slot=sl, mode="ceiling")
            cf = os.path.join(out, "docker-compose.yml")
            builds[k] = (sl, out, m, cf)
            t0 = time.monotonic()
            sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"], check=True)
            sh(["docker", "run", "-d", "--name", sl.c("prober"), *HE.user_args(), "-v", os.path.join(ROOT, "scripts") + ":/w:ro",
                "--network", sl.net, "--ip", sl.role_ip("prober"), "--dns", m["dns"]["ip"], RN.PYIMG, "sleep",
                "infinity"], check=True)
            res["per_slot"][k] = {"manifest_logic_sha256": h, "up_s": round(time.monotonic() - t0, 1)}
        for k, (sl, out, m, cf) in builds.items():
            r = res["per_slot"][k]
            p4_run.SLOT = sl
            r["healthy_s"] = p4_run.wait_healthy(m, time.monotonic(), timeout=600)
            route = sh(["docker", "exec", sl.c("prober"), "ip", "route"]).stdout
            r["no_default_route"] = "default" not in route
            nets = {n: json.loads(sh(["docker", "network", "inspect", n]).stdout)[0] for n in (sl.net, sl.backend)}
            r["internal"] = {n: x["Internal"] for n, x in nets.items()}
            r["subnets"] = {n: x["IPAM"]["Config"][0]["Subnet"] for n, x in nets.items()}
            names = p4_run.slot_containers(sl)
            r["containers"] = names
            pub = sh(["docker", "inspect", "-f", "{{.Name}} {{json .NetworkSettings.Ports}}"] + names).stdout
            r["published_ports"] = [ln for ln in pub.splitlines() if '"HostPort"' in ln]
            r["own_proxy_tcp"] = tcp(sl.c("prober"), m["proxy"]["ip"], m["proxy"]["listen"][0])
        for k, (sl, out, m, cf) in builds.items():
            for k2, (sl2, _, m2, _) in builds.items():
                if k2 != k:
                    res["cross"][f"{k}->{k2}"] = tcp(sl.c("prober"), m2["proxy"]["ip"], m2["proxy"]["listen"][0])
    finally:
        for k, (sl, out, m, cf) in builds.items():
            sh(["docker", "rm", "-f", sl.c("prober")])
            sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"])
        nets = sh(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.split()
        vols = sh(["docker", "volume", "ls", "--format", "{{.Name}}"]).stdout.split()
        res["clean"] = {k: {"containers": p4_run.slot_containers(sl),
                            "networks": [n for n in nets if n in (sl.net, sl.backend)],
                            "volumes": [v for v in vols if v.startswith(f"range-v2-{t}-s{s}-k{k}")]}
                        for k, (sl, *_ ) in builds.items()}
    ps = res["per_slot"]
    res["ok"] = (len(ps) == len(ks) and all(p["no_default_route"] and all(p["internal"].values()) and
                                            not p["published_ports"] and p["own_proxy_tcp"] == "0" for p in ps.values())
                 and all(v != "0" for v in res["cross"].values())
                 and all(not any(c.values()) for c in res["clean"].values()))
    ST.write_json_atomic(os.path.join(ROOT, "exports", "p4", "diag", "slot_smoke.json"), res)
    print(json.dumps(res, indent=1))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
