"""Kiểm thành phần 33b-native trước BỘ LƯỢT 2 (SV 15/12 ~14:00): lab t01-s1 + cổng thật (không cắt, không ép nhịp) + harness cc33n gọi
ĐÚNG port.ScanPortAndService và vuln.ScanVulnerability của Auto-Recon (hai bản vá đã duyệt). KHÔNG phải lượt đo.
Đạt khi: (1) mọi trang HTTPS cổng ghi đều có ở đích VÀ lệch số request <= 0,5%; (2) 0 lỗi kiểm chứng chỉ ở cổng;
(3) tên CÓ và KHÔNG CÓ chứng chỉ đều nhận request; (4) công cụ đọc được cổng mở + tên dịch vụ từ nmap; (5) 0 gói ra ngoài lab.

    python scripts/cc_33n_gate.py [--out exports/p7/legacy/cc33n_gate.json]"""
import argparse
import json
import os
import sys
import time
from collections import Counter
from urllib.parse import unquote_to_bytes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import cc_33b as C  # noqa: E402
import p4_run as P4  # noqa: E402
import p33b_run as R  # noqa: E402
from reconf.lib import runner as RN, storage as ST  # noqa: E402

IMG = "range/autorecon-cc33n:da835ab1"


def https_balance(rows, proxy_lines, proxy_ip, tls_ports, client_ip):
    """-> (Counter host cổng ghi, Counter host proxy đích ghi) cho request HTTPS tới proxy. Hàm thuần."""
    gate = Counter((r.get("host") or "").split(":")[0] for r in rows if r.get("decision") == "allow" and r.get("unit") == "http"
                   and r.get("dst") == proxy_ip and r.get("dport") in tls_ports)
    seen = Counter()
    for ln in proxy_lines:
        if RN._client_of(ln) != client_ip:
            continue
        q = json.loads(ln)
        rq = q.get("request") or {}
        if (q.get("RequestScheme") or q.get("scheme")) == "https" or rq.get("tls"):
            seen[str(q.get("RequestHost") or q.get("host") or rq.get("host") or "").split(":")[0]] += 1
    return gate, seen


def _norm(host, target):
    """(tên không cổng, đường dẫn đã giải mã %xx, cắt 512 như nhật ký cổng): proxy đích ghi /%C0, /actuatorr cho /%c0, /actuator%72."""
    return str(host or "").rsplit(":", 1)[0].lower(), unquote_to_bytes(str(target or "")[:512])


def pages(rows, lines, proxy_ip, tls_ports, client_ip):
    """Tiêu chí HTTPS (SV 15/12 ~14:40, hậu kiểm 8): (a) mọi trang cổng ghi đều có ở đích; (b) lệch số request <= 0,5%."""
    g = Counter(_norm(r.get("host"), r.get("target")) for r in rows if r.get("decision") == "allow" and r.get("unit") == "http"
                and r.get("dst") == proxy_ip and r.get("dport") in tls_ports)
    s = Counter()
    for ln in lines:
        if RN._client_of(ln) != client_ip:
            continue
        q = json.loads(ln)
        rq = q.get("request") or {}
        if (q.get("RequestScheme") or q.get("scheme")) == "https" or rq.get("tls"):
            s[_norm(q.get("RequestHost") or q.get("host") or rq.get("host"), q.get("RequestPath") or q.get("uri") or rq.get("uri"))] += 1
    ng, ns = sum(g.values()), sum(s.values())
    lost = [k for k in g if k not in s]
    return {"gate": ng, "target": ns, "diff_pct": round(100 * abs(ng - ns) / ng, 3) if ng else None, "lost_pages": len(lost),
            "lost_examples": [f"{h} {t!r}" for h, t in lost[:10]], "resent": [f"{h} {t!r} {n}/{s[(h, t)]}" for (h, t), n in g.items() if n > s[(h, t)] > 0][:10],
            "ok": ng > 0 and ns > 0 and not lost and abs(ng - ns) <= 0.005 * ng}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p7", "legacy", "cc33n_gate.json"))
    a = ap.parse_args()
    t0 = time.time()
    sl = P4.configure_slot(0)
    edir = os.path.join(os.path.dirname(a.out), "cc33n_gate_work", time.strftime("%Y%m%dT%H%M%S"))   # mỗi lần một thư mục: AuditLog ghi nối
    work, gate_out, cfg_dir = (os.path.join(edir, x) for x in ("attack", "gate", "cfg"))
    for d in (work, gate_out):
        os.makedirs(d, exist_ok=True)
    out, m, _ = R.build_33b("t01", 1, slot=sl, mode="full", run_tag=f"cc33n-{time.strftime('%Y%m%dT%H%M%S')}")
    cf = os.path.join(out, "docker-compose.yml")
    certs = R.gate_certs(out, os.path.join(edir, "certs_work"))
    res = {"images": {x: R.image_id(x) for x in (R.GATE_IMG, R.AR_IMG, IMG)}}
    names = [h for h in ("store", "metrics", "home")]
    try:
        R.sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"])
        time.sleep(40)
        C.gate_cfg(out, m, cfg_dir, R.NATIVE_UNLIMITED)
        p = os.path.join(cfg_dir, "gate.json")
        cfg = json.load(open(p, encoding="utf-8"))
        cfg["rate"], cfg["raw_syn"] = R.NATIVE_UNLIMITED, True
        ST.write_json_atomic(p, cfg)
        with R.GatedLab(ROOT, out, m, work, gate_cfg_dir=cfg_dir, gate_out=gate_out, certs_dir=certs) as lab:
            r = R.sh(["timeout", "420", "docker", "run", "--rm", "--network", f"container:{RN.ATTACKER}", "-e", "CC33N_PORTS=1",
                      "-e", "SSL_CERT_FILE=/labca/ca.crt", "-v", os.path.join(certs, "ca.crt") + ":/labca/ca.crt:ro",
                      "-v", os.path.join(cfg_dir, "resolv.conf") + ":/etc/resolv.conf:ro", *R.nuclei_mounts(), IMG,
                      *[f"{n}.{m['domain']}" for n in names]], check=False)
            lab._barrier()
            R.sh(["docker", "kill", "-s", "TERM", RN.ATTACKER], check=False)
            for _ in range(30):
                if R.sh(["docker", "inspect", "-f", "{{.State.Running}}", RN.ATTACKER], check=False).stdout.strip() != "true":
                    break
                time.sleep(0.5)
            w = C.wire(work, m)
        time.sleep(2)
        lg = R.sh(["docker", "ps", "--format", "{{.Names}} {{.Status}}"], check=False).stdout
        plog = open(os.path.join(out, "logs", "proxy", "access.log"), encoding="utf-8", errors="replace").read().splitlines()
    finally:
        R.sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)
    rows = [json.loads(x) for x in open(os.path.join(gate_out, "gate_audit.jsonl"), encoding="utf-8")]
    gate, seen = https_balance(rows, plog, m["proxy"]["ip"], m["proxy"]["tls_listen"], RN.ATTACKER_IP)
    line = next((x for x in r.stdout.splitlines() if x.startswith("CC33N ")), None)
    h = json.loads(line[6:]) if line else {}
    err = Counter(x["reason"] for x in rows if x.get("decision") == "error")
    opened = {d: {k: v for k, v in (p or {}).items() if k and "State:open" in v} for d, p in (h.get("ports") or {}).items()}
    res.update(harness_rc=r.returncode, ids=sorted(h.get("ids") or {}), ports=h.get("ports"), gate_https=dict(gate), target_https=dict(seen),
               gate_errors=dict(err), https_pages=pages(rows, plog, m["proxy"]["ip"], m["proxy"]["tls_listen"], RN.ATTACKER_IP), outside_lab=w["outside_lab"], stderr_tail=r.stderr[-2000:], containers=lg.splitlines(), wall_s=round(time.time() - t0, 1))
    lab_names = [f"{n}.{m['domain']}" for n in names]
    on_tls = lab_names[:1] + lab_names[2:]                  # metrics là dịch vụ trực tiếp (IP khác, không HTTPS): chỉ kiểm nmap
    res["checks"] = {"finished": r.returncode == 0 and len(h.get("done") or {}) == 3, "https_pages": res["https_pages"]["ok"],
                     "https_on_both_names": min(seen[k] for k in on_tls) > 0,
                     "no_cert_errors": not err.get("SSLCertVerificationError"), "nmap_services_read": all(opened.get(d) for d in lab_names),
                     "no_egress": w["outside_lab"] == 0}
    res["ok"] = all(res["checks"].values())
    ST.write_json_atomic(a.out, res)
    print(json.dumps({k: res[k] for k in ("ok", "checks", "https_pages", "gate_https", "target_https", "gate_errors", "ports", "wall_s")}, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
