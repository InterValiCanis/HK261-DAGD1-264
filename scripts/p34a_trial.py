"""TASK 34a: 1 lần chạy THỬ (không phải run đo) của thư viện v2+passive trên t01-s1 — lab tối thiểu (CoreDNS + nguồn CT +
3 nguồn giả lập crt.sh/Wayback/RDAP), attacker + sniffer như runner, 2 action qua Gateway (nguồn thụ động khai trong ROE).

    python scripts/p34a_trial.py [--variant t01:1] [--out exports/p34a/trial_t01-s1.json]

Kiểm: Gateway cho phép đúng 2 action tới nguồn thụ động, từ chối khi đích không phải nguồn; worker nhận dữ liệu (fact
domain_dns + ứng viên URL); log máy chủ giả lập ghi đúng 2 yêu cầu từ IP attacker; sniffer: 0 đơn vị phía mục tiêu.
"""
import argparse
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from reconf.gateway.gateway import Gateway  # noqa: E402
from reconf.lib import library as L, runner as RN, storage as ST  # noqa: E402
from reconf.lib_plus import passive as LP  # noqa: E402
from v2 import generate as G, passive_plus_build as PPB  # noqa: E402


def sh(a, check=True):
    return subprocess.run(a, check=check, capture_output=True, text=True, encoding="utf-8", errors="replace")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", default="t01:1")
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p34a", "trial_t01-s1.json"))
    a = ap.parse_args(argv)
    tid, seed = a.variant.split(":")[0], int(a.variant.split(":")[1])
    if tid in ("t05", "t06", "n01"):
        raise SystemExit("held-out: không chạy")
    out, m, h = G.build(tid, seed, run_tag="p34a", passive_plus=True)
    RN.configure(G.slot_of(m))
    pp = json.load(open(os.path.join(out, "passive_plus", "pp_manifest.json"), encoding="utf-8"))
    cf = os.path.join(out, "docker-compose.yml")
    ct_c = next(s["container"] for s in m["passive_sources"] if s["kind"] == "ct")
    res = {"variant": f"{tid}-s{seed}", "manifest_sha256": h, "label": pp["label"], "passive_plus": pp,
           "plus_config_sha256": LP.plus_config_sha256(), "library_config_sha256": L.library_config_sha256(),
           "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    try:
        sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull", "dns", ct_c, pp["container"]])
        time.sleep(3)
        srcs = sorted(m["roe"]["passive_sources"]) + [LP.RDAP_HOST, LP.ARCHIVE_HOST]
        gw = Gateway(m["roe"]["allow_domains"], m["roe"]["allow_cidrs"], budget={"requests": 10},
                     killfile=os.path.join(out, "KILL"), passive_sources=srcs, rate_limit=L.RATE_LIMIT)
        st = L.State(m["domain"], m["dns"]["ip"], m["roe"]["allow_cidrs"], L.deny_ips_of(m))
        rows = []
        with RN.Lab(ROOT, out, m, os.path.join(out, "attack")) as lab:
            res["attacker_no_default_route"] = "default" not in sh(["docker", "exec", RN.ATTACKER, "ip", "route"],
                                                                   check=False).stdout
            bad = LP.make_action("rdap_query", m["domain"])
            bad.target = m["domain"]
            res["refusal_check"] = gw.authorize(bad).reason
            for i, name in enumerate(LP.ORDER_PLUS):
                act = LP.make_action(name, m["domain"])
                d = gw.authorize(act)
                row = {"i": i, "action": name, "target": act.target, "decision": d.reason}
                if d.allow:
                    before = set(st.facts)
                    pl = LP.plan(st, name, m["domain"], pp["ip"])
                    pl.spec["rate"] = L.RATE_LIMIT
                    lab.mark()
                    o = lab.worker(pl.spec, f"pp{i}")
                    meas = lab.measure("passive")
                    pl.apply(o["result"])
                    gw.charge({"requests": 1})
                    r = o["result"] or {}
                    row.update(status=r.get("status"), body_bytes=len(r.get("body_head") or ""),
                               new_facts=sorted(list(k) for k in set(st.facts) - before),
                               target_units=meas["units"], measure=meas)
                rows.append(row)
        res["actions"] = rows
        res["candidates"] = {k: sorted(v) for k, v in st.cands.items()}
        logp = os.path.join(out, "logs", "passive_plus", "access.jsonl")
        acc = [json.loads(x) for x in open(logp, encoding="utf-8")] if os.path.exists(logp) else []
        res["server_log"] = acc
        res["checks"] = {
            "gateway_ok_2": sum(r["decision"] == "ok" for r in rows) == 2,
            "refused_off_source": res["refusal_check"] == "passive_off_source",
            "facts_from_both": all(r.get("new_facts") for r in rows),
            "server_saw_2_from_attacker": len(acc) == 2 and all(x["client"] == RN.ATTACKER_IP for x in acc),
            "zero_target_units": all(r.get("target_units") == 0 for r in rows),
            "no_default_route": res["attacker_no_default_route"],
            "frozen_library": L.library_config_sha256().startswith("6f995179")}
        res["ok"] = all(res["checks"].values())
    finally:
        sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans"], check=False)
    res["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    ST.write_json_atomic(a.out, res)
    print(json.dumps({"ok": res.get("ok"), "checks": res.get("checks")}, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
