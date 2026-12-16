"""P6/EV7 (TASK 16): smoke HA TANG cho topology held-out t05, t06 + niem phong bang bam. KHONG trinh sat:
khong p4_run, khong thu vien, khong oracle/GT recall, khong in recall.

    python scripts/p6_heldout_smoke.py [--seed 1] [--slot 3] [--only t06]   -> exports/ev/ev7_heldout.{md,json} (chi trang thai + bam)

Moi topology (seed khoa = 1):
  - EV7 cau truc (v2.generate.ev7) tren manifest;
  - khoi dong khoe: gen.build (ceiling) + compose up + p4_run.wait_healthy (moi endpoint khoe), prober khong co
    default route, compose down sach (ham smoke cua scripts/ev8_seeds.py);
  - canary 0 request (scripts/canary_check.run tren CHINH topology o khe rieng: adapter -> redirector -> C_in = 0,
    moi container -> C_out = 0, doi chung duong = 1);
  - niem phong: sha256 manifest (gen.manifest_hash), sha256 template, sha256 range/catalog_heldout.yaml.
GT held-out: CHUA dung (thieu manifest route GT cho petclinic, petstore3, gitea; xem from_code.md) -> gt_sha256 = null.
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from v2 import generate as gen  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

OUT = os.path.join(ROOT, "exports", "ev", "ev7_heldout")
HELDOUT = ("t05", "t06", "n01")          # n01: doi chung am (TASK 16b) - kiem cau truc rieng thay EV7


def _sha(p):
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


def negative_struct(m):
    """Doi chung am n01: dung 1 ten -> 1 IP, 1 host nginx, cong 80, khong TLS/CT/wildcard, pDNS == ban ghi that."""
    recs = m["dns"]["records"]
    checks = {"one_name": len(recs) == 1 and recs[0]["name"] == "void." + m["domain"],
              "one_ip": len({r["ip"] for r in recs}) == 1 and recs[0]["ip"] == m["proxy"]["ip"],
              "one_host_nginx": [h["app"] for h in m["hosts"]] == ["nginx"],
              "port_80_only": m["proxy"]["listen"] == [80] and not m["proxy"]["tls"],
              "no_tls_no_ct": not m["tls"]["certs"] and all(x["kind"] != "ct" for x in m["passive_sources"]),
              "no_wildcard": not m["dns"]["wildcard"],
              "pdns_only_real": [(r["name"], r["ip"]) for r in m["pdns"]["records"]] == [(r["name"], r["ip"]) for r in recs]
              and all(r["status"] == "current" for r in m["pdns"]["records"])}
    return all(checks.values()), checks


def seal(tid, seed):
    m = gen.resolve(tid, seed)
    if m.get("negative"):
        ok, checks = negative_struct(m)
        return {"variant": f"{tid}-s{seed}", "manifest_sha256": gen.manifest_hash(m),
                "template_sha256": _sha(os.path.join(gen.TEMPLATES, tid + ".yaml")),
                "catalog_heldout_sha256": _sha(os.path.join(gen.RANGE, "catalog_heldout.yaml")),
                "ev7": ok, "negative_checks": checks, "apps": ["nginx"], "gt_sha256": None,
                "gt_status": "GT ky vong (dac ta, 16c): domain_dns 1, ip 1, service 1, technology {nginx}; endpoint/exposure rong"}
    return {"variant": f"{tid}-s{seed}", "manifest_sha256": gen.manifest_hash(m),
            "template_sha256": _sha(os.path.join(gen.TEMPLATES, tid + ".yaml")),
            "catalog_heldout_sha256": _sha(os.path.join(gen.RANGE, "catalog_heldout.yaml")),
            "ev7": bool(gen.ev7(m)), "apps": sorted({h["app"] for h in m["hosts"]}),
            "gt_sha256": None, "gt_status": "chua dung: thieu manifest route GT petclinic/petstore3/gitea"}


def main(argv):
    opt = lambda n, d: argv[argv.index(n) + 1] if n in argv else d  # noqa: E731
    seed, slot = int(opt("--seed", "1")), int(opt("--slot", "3"))
    import ev8_seeds as E
    import canary_check as CC
    E.SMOKE_SLOT = slot
    rep = {"seed": seed, "no_recon": True, "variants": []}
    only = opt("--only", None)
    for t in [x for x in HELDOUT if not only or x == only]:
        r = seal(t, seed)
        if "--no-lab" not in argv:
            s = E.smoke(t, seed)
            r["smoke"] = {k: s.get(k) for k in ("healthy", "no_default_route", "clean", "seconds", "error", "ok")}
            c = CC.run(t, seed, slot)
            r["canary"] = {"ok": c.get("ok"), "clean": c.get("clean"), "checks": c.get("checks"),
                           "detail": {k: v for k, v in c.items() if k not in ("ok", "clean", "checks")}}
        r["ok"] = bool(r["ev7"] and (r.get("smoke") or {}).get("ok") and (r.get("canary") or {}).get("ok")
                       and (r.get("canary") or {}).get("clean"))
        rep["variants"].append(r)
        print(json.dumps({"variant": r["variant"], "ok": r["ok"]}), flush=True)
    rep["ok"] = all(v["ok"] for v in rep["variants"])
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    out = opt("--out", OUT + (f"_{only}" if only else ""))
    ST.write_json_atomic(out + ".json", rep)
    md = ["# P6/EV7 held-out — smoke hạ tầng + niêm phong (KHÔNG trinh sát, KHÔNG recall)", "",
          "| biến thể | EV7 | khỏe | không route mặc định | dọn sạch | canary ok/sạch | manifest sha256 | GT |",
          "|---|---|---|---|---|---|---|---|"]
    for v in rep["variants"]:
        s, c = v.get("smoke") or {}, v.get("canary") or {}
        md.append(f"| {v['variant']} | {v['ev7']} | {s.get('healthy')} | {s.get('no_default_route')} | {s.get('clean')} | "
                  f"{c.get('ok')}/{c.get('clean')} | `{v['manifest_sha256']}` | {v['gt_status']} |")
    md += ["", f"template sha256: " + ", ".join(f"{v['variant']} `{v['template_sha256'][:16]}`" for v in rep["variants"]),
           f"catalog_heldout sha256: `{rep['variants'][0]['catalog_heldout_sha256'][:16]}`", "",
           f"Hạ tầng held-out: **{'ĐẠT' if rep['ok'] else 'KHÔNG ĐẠT'}**. GT held-out chưa dựng (thiếu manifest route)."]
    ST.write_text_atomic(out + ".md", "\n".join(md) + "\n")
    return rep


if __name__ == "__main__":
    sys.exit(0 if main(sys.argv)["ok"] else 1)
