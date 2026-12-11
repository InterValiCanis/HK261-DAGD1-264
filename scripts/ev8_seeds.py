"""EV8 (TASK 15): sinh 40 bien the dev (range/spec/seeds.yaml, khoa truoc) va kiem tu dong; smoke khoi dong khoe 1 bien
the MOI moi topology (khong chay thu vien, khong oracle, khong tan cong).

    python scripts/ev8_seeds.py [--no-smoke]   -> exports/ev/ev8.{md,json}

Kiem:
  - khong hai bien the (trong 40) TRUNG vector vi tri (v2.generate.position_vector: app, cong, scheme, sau proxy);
  - moi bien the thoa cau truc EV7 (v2.generate.ev7: >= 4 app, >= 5 host/vhost, >= 2 cong khong chuan, >= 1 host TLS
    co dinh);
  - smoke (seed `smoke_seed` moi topology): gen.build khe 3 (ceiling), compose up, prober khe, p4_run.wait_healthy
    (moi endpoint khoe + seed WordPress exit 0), prober KHONG co default route, compose down sach.
"""
import itertools
import json
import os
import sys
import time

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from v2 import generate as gen  # noqa: E402
from reconf.lib import hostenv as HE, storage as ST  # noqa: E402

SEEDS = os.path.join(ROOT, "range", "spec", "seeds.yaml")
OUT = os.path.join(ROOT, "exports", "ev", "ev8")
SMOKE_SLOT = 3


def load_seeds(path=SEEDS):
    doc = yaml.safe_load(open(path, encoding="utf-8"))
    return [(t, s) for t, ss in sorted(doc["dev"].items()) for s in ss], doc.get("smoke_seed")


def check_variants(pairs, resolve=gen.resolve):
    rows, vec = [], {}
    for t, s in pairs:
        m = resolve(t, s)
        su = gen.summary(m)
        pv = gen.position_vector(m)
        rows.append({"variant": f"{t}-s{s}", "ev7": bool(gen.ev7(m)), "apps": su["apps"],
                     "hosts_vhosts": su["hosts_vhosts"], "nonstandard_ports": su["nonstandard_ports"],
                     "fixed_tls": any(h["tls_fixed"] and h["tls"] for h in m["hosts"]),
                     "manifest_sha256": gen.manifest_hash(m)})
        vec[f"{t}-s{s}"] = pv
    dups = [[a, b] for a, b in itertools.combinations(sorted(vec), 2) if vec[a] == vec[b]]
    return {"n": len(rows), "rows": rows, "duplicate_position_vectors": dups,
            "all_ev7": all(r["ev7"] for r in rows), "unique_positions": not dups}


def smoke(t, s):
    import p4_run as P
    import pilot_v2 as PV
    from reconf.lib.runner import PYIMG
    sl = P.configure_slot(SMOKE_SLOT)
    out, m, _ = gen.build(t, s, slot=sl, mode="ceiling")
    cf = os.path.join(out, "docker-compose.yml")
    prober = sl.c("prober")
    res = {"variant": f"{t}-s{s}", "slot": sl.k}
    t0 = time.monotonic()
    try:
        P.sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"])
        P.sh(["docker", "run", "-d", "--name", prober, "--cap-drop", "NET_RAW", *HE.user_args(),
              "-v", os.path.join(ROOT, "scripts") + ":/w:ro", "--network", sl.net, "--ip", sl.role_ip("prober"),
              "--dns", m["dns"]["ip"], PYIMG, "sleep", "infinity"])
        res["no_default_route"] = "default" not in P.sh(["docker", "exec", prober, "ip", "route"]).stdout
        res["health_first_s"] = P.wait_healthy(m, t0)
        res["healthy"] = True
    except Exception as ex:  # noqa: BLE001
        res["healthy"] = False
        res["error"] = (str(ex) + (getattr(ex, "stderr", "") or ""))[-800:]
    finally:
        P.sh(["docker", "rm", "-f", prober], check=False)
        P.sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)
        HE.reclaim(out)
        left = P.slot_containers(sl)
        res["clean"] = not left
    res["seconds"] = round(time.monotonic() - t0, 1)
    res["ok"] = bool(res.get("healthy") and res.get("no_default_route") and res["clean"])
    return res


def render(rep):
    c = rep["check"]
    md = ["# EV8 — 40 biến thể dev (t01–t04 × seed 1..10, khoá trước ở range/spec/seeds.yaml)", "",
          f"- Vector vị trí duy nhất: **{'ĐẠT' if c['unique_positions'] else 'KHÔNG ĐẠT'}** "
          f"(trùng: {c['duplicate_position_vectors'] or 'không'})",
          f"- Cấu trúc EV7 ở MỌI biến thể: **{'ĐẠT' if c['all_ev7'] else 'KHÔNG ĐẠT'}**", "",
          "| biến thể | EV7 | app | host/vhost | cổng không chuẩn | TLS cố định | manifest sha256 |", "|---|---|---|---|---|---|---|"]
    md += [f"| {r['variant']} | {'ok' if r['ev7'] else 'KHÔNG'} | {r['apps']} | {r['hosts_vhosts']} | "
           f"{','.join(map(str, r['nonstandard_ports']))} | {r['fixed_tls']} | `{r['manifest_sha256'][:12]}` |"
           for r in c["rows"]]
    md += ["", "## Smoke khởi động (seed mới, không chạy thư viện)", "",
           "| biến thể | khỏe | không route mặc định | dọn sạch | giây | lỗi |", "|---|---|---|---|---|---|"]
    md += [f"| {s['variant']} | {s.get('healthy')} | {s.get('no_default_route')} | {s.get('clean')} | {s['seconds']} | "
           f"{(s.get('error') or '')[:120]} |" for s in rep.get("smoke", [])]
    md += ["", f"**EV8: {'ĐẠT' if rep['ok'] else 'KHÔNG ĐẠT'}** (vị trí duy nhất + EV7 mọi biến thể + smoke khỏe)."]
    return "\n".join(md) + "\n"


def main(argv):
    pairs, smoke_seed = load_seeds()
    rep = {"seeds_file": "range/spec/seeds.yaml", "check": check_variants(pairs), "smoke": []}
    if "--no-smoke" not in argv:
        for t in sorted({t for t, _ in pairs}):
            r = smoke(t, smoke_seed)
            rep["smoke"].append(r)
            print(json.dumps({k: r.get(k) for k in ("variant", "ok", "seconds")}), flush=True)
    rep["ok"] = rep["check"]["unique_positions"] and rep["check"]["all_ev7"] and \
        bool(rep["smoke"]) and all(s["ok"] for s in rep["smoke"])
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    ST.write_json_atomic(OUT + ".json", rep)
    ST.write_text_atomic(OUT + ".md", render(rep))
    return rep


if __name__ == "__main__":
    r = main(sys.argv)
    print(json.dumps({"ok": r["ok"], "unique": r["check"]["unique_positions"], "ev7": r["check"]["all_ev7"]}))
