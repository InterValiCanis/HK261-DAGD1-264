"""Chan doan M3 vong 0 (offline): moi muc M3 -> tien dieu kien khong thoa, action le ra mo duong, nguyen nhan goc.
    python scripts/p4_m3_diag.py  -> exports/p4/diag/m3_diagnosis.{json,md}
Nguyen nhan goc gan theo ORIGIN cua muc (endpoint, exposure qua endpoint, header theo origin) hoac theo IP/dich vu."""
import json, os, sys
from collections import Counter, defaultdict
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import p4_diag as D  # noqa: E402

EXP = os.path.join(ROOT, "exports", "p4")
ROOTS = {
    "R1_ten_khong_nguon_cong_khai": ("ten host khong co trong CT/pDNS/wordlist/link -> IP khong bao gio biet -> khong quet"
                                     " cong, khong probe", "dns_brute/vhost_enum (ten khong co trong nguon) - KHONG phai"
                                     " loi DAG; mo rong (quet CIDR) ngoai pham vi", "khong sua (thieu nguon, M1 phia ten)"),
    "R2_wildcard_mot_cong": ("ten co nguon chung thuc (pDNS) bi gan wildcard vi '/' o cong 80 giong ten ngau nhien; vhost"
                             " that o cong khac", "vhost_enum kiem lai tren tung cong mo -> origin (ten, cong)",
                             "SUA: attested_wildcard_names + vhost_enum ghi origin (test_dag_fixes 3,4)"),
    "R3_goc_redirect_cong_khac": ("'/' redirect sang cong khac cung host (MinIO API -> console) -> origin 'khong song' ->"
                                  " khong action nao chay", "http_probe danh dau song -> cd/crawl/nuclei",
                                  "SUA: root_live (test_dag_fixes 2)"),
    "R4_host_thieu_cong": ("header Host thieu cong khac mac dinh -> app tra Location tuyet doi mat cong -> redirect bi coi"
                           " la sang origin khac -> origin 'khong song' / muc thanh 'redirect'",
                           "http_probe / cd voi Host dung (host:port)", "SUA: labhttp.host_value (test_dag_fixes 1)"),
}


def origin_root(d, o, ctx):
    if not o:
        return None
    s, h, p = urlsplit(o).scheme, (urlsplit(o).hostname or "").lower(), urlsplit(o).port
    known = ("domain_dns", h) in d["fdict"] or h.replace(".", "").isdigit()
    ip = next((r["ip"] for r in d["m"]["dns"]["records"] if r["name"] == h), h)
    probed = any(e["target"] == o for e in d["log"] if e["action"] == "http_probe")
    nm = d["m"]["dns"]
    if not probed:
        if known and nm.get("wildcard") and ip == nm.get("wildcard_target"):
            return "R2_wildcard_mot_cong"
        return "R1_ten_khong_nguon_cong_khai"
    if h.replace(".", "").isdigit() and d["m"]["proxy"]["app"] == "traefik" and p == 8080:
        return "R4_host_thieu_cong"
    return "R3_goc_redirect_cong_khac"


def main():
    dg = json.load(open(os.path.join(EXP, "diag", "diag_ceiling.json"), encoding="utf-8"))["variants"]
    out, tot = {}, Counter()
    for v in sorted(dg):
        d = D.load(v)
        gt = {(f["type"], f["value"]): f for f in d["gt"]["facts"]}
        rows = []
        for it in dg[v]["items"]:
            if it["label"] != "M3":
                continue
            t, val = it["type"], it["value"]
            a = gt[(t, val)]["attributes"]
            o = None
            if t == "endpoint":
                o = a["origin"]
            elif t == "exposure":
                ep = a.get("endpoint")
                o = gt[("endpoint", ep)]["attributes"]["origin"] if ep and ("endpoint", ep) in gt else \
                    (val.split(":", 1)[1].split("#")[0] if "#header:" in val else None)
            elif t == "technology":
                svc = a["services"]
                o = None
                r = "R1_ten_khong_nguon_cong_khai"
            if t in ("ip", "service"):
                r = "R1_ten_khong_nguon_cong_khai"
            elif t != "technology":
                r = origin_root(d, o, None)
            rows.append({"type": t, "value": val, "origin": o, "root": r, "cause_lib": it["evidence"].get("cause_lib"),
                         "precondition": ROOTS[r][0], "would_open": ROOTS[r][1], "fix": ROOTS[r][2]})
            tot[r] += 1
        out[v] = rows
    res = {"by_root": dict(tot), "variants": out,
           "by_variant_root": {v: dict(Counter(x["root"] for x in rs)) for v, rs in out.items()}}
    json.dump(res, open(os.path.join(EXP, "diag", "m3_diagnosis.json"), "w", encoding="utf-8"), indent=1,
              ensure_ascii=False)
    return res


if __name__ == "__main__":
    r = main()
    print(json.dumps({"by_root": r["by_root"], "by_variant_root": r["by_variant_root"]}, indent=1))
    for v, rs in r["variants"].items():
        c = Counter((x["root"], x["origin"] or x["value"]) for x in rs)
        for (root, o), n in sorted(c.items()):
            print(v, n, root, o)
