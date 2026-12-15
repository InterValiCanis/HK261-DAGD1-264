"""TASK 33b: chạy Auto-Recon (bản vá allowlist) MỘT preset trên MỘT biến thể dev, qua cổng 34c (L3 + L7), trong lab.

    python scripts/p33b_run.py basic t01:1 [--b-max 10000] [--trial]
    python scripts/p33b_run.py basic t01:1 --native          # 33b-native: không cắt ngân sách, không ép nhịp, trần 60 phút

Chế độ --native (SV 15/12 ~12:05, quyết định SAU KHI xem thử 3): đối chứng lịch sử, KHÔNG cùng ngân sách. Cổng vẫn đứng giữa
để giữ phạm vi và ghi mọi request; hợp lệ khi 0 gói ra ngoài lab, có đầu ra, không rớt gói bắt, không restart/OOM.

- Lab: p4_run.one (cùng topology, oracle GT, cảm biến, hạch toán) với build có dịch vụ giả 34a (crt.sh, CDX, RDAP).
- Container cổng THAY attacker (cùng tên, cùng IP lab -> sniffer/IDS/proxy không đổi); Auto-Recon chạy trong netns của cổng
  (--network container:<cổng>), uid 1000; cổng lọc theo owner (legacy_gate.shared_ns_rules), giữ nhịp + cắt B_max.
- Kiểm (run thử, QĐ SV ~12:52 điểm 3): (i) 0 gói ra ngoài lab; (ii) DNS tới 8.8.x được chuyển về CoreDNS; (iii) công cụ lấy được
  dữ liệu từ crt.sh/CDX giả; (iv) <= 40 đơn vị/1 s (ngưỡng kiểm 41); (v) dừng đúng ở B_max và vẫn ghi đầu ra.
Ảnh: range/legacy-gate:33b (range/legacy/gate), range/autorecon:da835ab1-lab (range/legacy/autorecon, ngữ cảnh = clone ngoài
repo đã áp bản vá). Đặc tả: notes/spec_33b_c_d.md. Kết quả: exports/p7/legacy/<biến thể>/autorecon_<preset>/.
"""
import argparse
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import p4_run as P4  # noqa: E402
from reconf.gate import legacy_gate as G, l7_proxy as L7  # noqa: E402
from reconf.lib import inventory as INV, resources as RS, runner as RN, storage as ST  # noqa: E402

GATE_IMG = "range/legacy-gate:33b"
AR_IMG = "range/autorecon:da835ab1-lab"
PRESETS = ("basic", "moderate", "comprehensive")
HARD_CAP_S = 3 * 3600
NATIVE_CAP_S = 3600
NATIVE_UNLIMITED = 10 ** 9          # B_max và nhịp của Pacer: đủ lớn để không bao giờ cắt hay giữ chậm
NUCLEI_IN = "/nuclei-allow"         # trong container công cụ; bản vá đọc AR_NUCLEI_TEMPLATES
EXP = os.path.join(ROOT, "exports", "p7", "legacy")
HELD_OUT = {"t05", "t06", "n01"}


def sh(args, check=True, **kw):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check, **kw)


def nuclei_mounts():
    """Allowlist Nuclei ghim hash, gắn CHỈ ĐỌC cho bản vá vuln.go. Kiểm hash trước; lệch -> raise. Thiếu biến này thì bản vá
    nhận thư mục rỗng (lỗi có ở thử 1-3, không lộ vì bị cắt ngân sách trước bước Nuclei; phát hiện 15/12 khi làm --native)."""
    P4.nuclei_preflight()
    groups = sorted(RS.nuclei_allowlist()["groups"])
    return [*sum((["-v", os.path.join(RS.NUCLEI_ALLOW_DIR, g) + f":{NUCLEI_IN}/{g}:ro"] for g in groups), []),
            "-e", "AR_NUCLEI_TEMPLATES=" + ",".join(f"{NUCLEI_IN}/{g}" for g in groups)]


def image_id(img):
    return sh(["docker", "image", "inspect", "-f", "{{.Id}}", img], check=False).stdout.strip() or None


def gate_certs(out, work):
    """Thư mục chứng chỉ cho cổng: chứng chỉ CA lab của đích (certs/<fqdn>.*) + chứng chỉ dịch vụ giả theo từng tên SAN
    + chứng chỉ mặc định TỰ KÝ (như Traefik với host lạ)."""
    d = os.path.join(work, "gate_certs")
    os.makedirs(d, exist_ok=True)
    src = os.path.join(out, "certs")
    for f in os.listdir(src):
        if f.endswith((".crt", ".key")) and not f.startswith("ca."):
            shutil.copy(os.path.join(src, f), d)
    shutil.copy(os.path.join(src, "ca.crt"), d)          # chỉ chứng chỉ CA (không khoá CA)
    pp = os.path.join(out, "passive_plus")
    for name in ("crt.sh", "web.archive.org", "rdap.passive.lab"):
        for x in ("crt", "key"):
            shutil.copy(os.path.join(pp, f"pp.{x}"), os.path.join(d, f"{name}.{x}"))
    if not os.path.exists(os.path.join(d, "default.crt")):
        sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.path.join(d, "default.key"),
            "-out", os.path.join(d, "default.crt"), "-days", "2", "-subj", "/CN=DEFAULT CERT"])
    return d


class GatedLab(RN.Lab):
    """Như Lab, nhưng container attacker được THAY bằng container cổng (cùng tên + IP + mount /w, /o)."""

    def __init__(self, *a, gate_cfg_dir=None, gate_out=None, certs_dir=None, **kw):
        super().__init__(*a, **kw)
        self.gate_cfg_dir, self.gate_out, self.certs_dir = gate_cfg_dir, gate_out, certs_dir

    def __enter__(self):
        super().__enter__()
        sh(["docker", "rm", "-f", RN.ATTACKER])
        sh(["docker", "run", "-d", "--name", RN.ATTACKER, "--network", RN.NETWORK, "--ip", RN.ATTACKER_IP,
            "--dns", self.m["dns"]["ip"], "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
            *sum((["--add-host", f"{s['fqdn']}:{s['ip']}"] for s in self.m["passive_sources"]), []),
            "-v", os.path.join(self.root, "scripts") + ":/w:ro", "-v", os.path.join(self.root, "src") + ":/src:ro",
            "-v", self.work + ":/o", "-v", self.gate_cfg_dir + ":/cfg:ro", "-v", self.gate_out + ":/out",
            "-v", self.certs_dir + ":/gcerts:ro", GATE_IMG, "/cfg/gate.json"])
        ready = os.path.join(self.gate_out, "gate_ready")
        for _ in range(100):
            if os.path.exists(ready):
                break
            if sh(["docker", "inspect", "-f", "{{.State.Running}}", RN.ATTACKER], check=False).stdout.strip() != "true":
                raise RuntimeError("DUNG: container cổng dừng: " + sh(["docker", "logs", RN.ATTACKER], check=False).stderr[-1500:])
            time.sleep(0.3)
        else:
            raise RuntimeError("DUNG: cổng không sẵn sàng sau 30 s")
        return self


def max_window(ts):
    return G.max_in_window(ts) if ts else 0


def phases(log_lines, rows):
    """(iii-b) mốc từng giai đoạn Auto-Recon từ `docker logs -t` ("<RFC3339> [*] <tên> : Start..." / ": Finished ...")
    + chi phí cổng đã tiêu tại mốc đó (spent lớn nhất của dòng audit có t <= mốc)."""
    import bisect
    import datetime as dt
    import re
    pts = sorted((r["t"], r.get("spent") or 0) for r in rows if isinstance(r.get("t"), (int, float)))
    ts = [x[0] for x in pts]
    best = []
    for x in pts:
        best.append(max(best[-1], x[1]) if best else x[1])
    out, seen = [], set()
    for ln in log_lines:
        mt = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)Z\s+.*?\[\*\]\s+(.+?)\s+:\s+(Start|Finished)", ln)
        if not mt:
            continue
        frac = (mt.group(1) + ".0").split(".")
        key = (mt.group(2).strip(), mt.group(3))
        if key in seen:                                      # công cụ in lại cả bảng trạng thái nhiều lần: lấy lần đầu
            continue
        seen.add(key)
        t = dt.datetime.strptime(frac[0], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp() + \
            float("0." + frac[1][:6])
        i = bisect.bisect_right(ts, t)
        out.append({"phase": mt.group(2).strip(), "event": mt.group(3).lower(), "t": round(t, 3),
                    "spent_at": best[i - 1] if i else 0})
    return out


def stamped(text):
    """docker logs -t: công cụ in "\\r[*] ..." nên dấu thời gian và nội dung bị splitlines() tách đôi -> bỏ \\r trước khi tách."""
    return text.replace("\r", "").split("\n")


def native_verdict(chk, summ, hard_cap, dropped):
    """Hợp lệ của run --native. Không xét nhịp và ngân sách (chỉ ghi số đo)."""
    v = {"no_egress": chk["i_no_egress"]["ok"], "gate_never_cut": not summ.get("exhausted"),
         "finished_by_itself": not hard_cap, "output_written": chk["v_budget_cut_and_output"]["output_written"],
         "capture_drops == 0": dropped == 0}
    return v, v["no_egress"] and v["gate_never_cut"] and v["capture_drops == 0"]


def checks(m, edir, gate_out, build, work, ar_rc, result_path, phase_rows=None, cc_path=None):
    """Kiểm (i), (ii), (iii-a), (iii-b), (iv), (v) (sửa đổi 14/12 21:05: (iii) tách — iii-a từ kiểm thành phần riêng,
    iii-b = mốc giai đoạn + chi phí; nhãn 'đã xem dữ liệu lần thử 2')."""
    rows = [json.loads(x) for x in open(os.path.join(gate_out, "gate_audit.jsonl"), encoding="utf-8")]
    summ = json.load(open(os.path.join(gate_out, "gate_summary.json"), encoding="utf-8"))
    lab_nets = [ipaddress.ip_network(m["network"]["subnet"])]
    # (i) sniffer: mọi gói từ IP cổng trên bridge lab phải tới đích trong lab (mạng --internal: không route ra ngoài)
    elines = open(os.path.join(work, "bridge_events.log"), encoding="utf-8").read().splitlines()
    ev = [ln.split() for ln in elines if ln[:2] in ("S ", "H ", "D ")]
    outside = [e for e in ev if not any(ipaddress.ip_address(e[1]) in n for n in lab_nets)]
    hard = [e for e in ev if e[1] in G.HARDCODED_RESOLVERS]
    denied = [r for r in rows if r.get("decision") == "deny"]
    # (ii) DNS cứng -> CoreDNS
    redirect = [r for r in rows if r.get("reason") == "redirect"]
    dns_logs = sh(["docker", "logs", RN.DNS_CONTAINER], check=False)
    coredns_from_gate = sum(1 for ln in (dns_logs.stdout + dns_logs.stderr).splitlines() if RN.ATTACKER_IP in ln)
    # (iii) dịch vụ giả 34a
    ppl = os.path.join(build, "logs", "passive_plus", "access.jsonl")
    pp = [json.loads(x) for x in open(ppl, encoding="utf-8")] if os.path.exists(ppl) else []
    pp_hosts = sorted({str(r.get("host")) for r in pp})
    out = json.load(open(result_path, encoding="utf-8")) if result_path and os.path.exists(result_path) else None
    # (iv) tốc độ: đơn vị cho qua ở cổng (L3 + L7) + gói mạng thấy ở sniffer
    ts_units = [r["t"] for r in rows if r.get("decision") in ("allow", "deny") and r.get("unit") in ("dns", "probe", "http")]
    res = {
        "i_no_egress": {"ok": not outside, "sniffer_events": len(ev), "outside_lab": len(outside),
                        "hardcoded_resolver_dst_on_bridge": len(hard),
                        "gate_denied": len(denied), "denied_reasons": _count(r.get("reason") for r in denied)},
        "ii_dns_redirect": {"ok": bool(redirect) and coredns_from_gate > 0, "redirected": len(redirect),
                            "coredns_lines_from_gate_ip": coredns_from_gate},
        "iii_a_component": _cc(cc_path),
        "iii_b_phases": {"ok": bool(phase_rows), "label": "đã xem dữ liệu lần thử 2",
                         "phases": phase_rows or [],
                         "passive_requests_in_run": len(pp), "hosts": pp_hosts,
                         "paths": sorted({str(r.get("path"))[:80] for r in pp})[:20],
                         "note": "không bắt buộc tới giai đoạn thụ động trong B_max; ghi đúng như đo"},
        "iv_rate": {"ok": max_window(ts_units) <= 41 and (RN.rate_max_1s(elines) or 0) <= 41,
                    "gate_units_max_1s": max_window(ts_units), "sniffer_max_1s": RN.rate_max_1s(elines)},
        "v_budget_cut_and_output": {"ok": bool(summ.get("exhausted")) and summ.get("spent") == summ.get("b_max")
                                    and out is not None,
                                    "spent": summ.get("spent"), "b_max": summ.get("b_max"),
                                    "exhausted": summ.get("exhausted"), "t_cut": summ.get("t_cut"),
                                    "tool_exit": ar_rc, "output_written": out is not None},
    }
    res["all_ok"] = all(v["ok"] for v in res.values() if isinstance(v, dict))
    return res, summ


def _cc(path):
    """(iii-a): kết quả kiểm thành phần scripts/cc_33b.py (subfinder + waybackurls của Auto-Recon với crt.sh/CDX giả)."""
    if not path or not os.path.exists(path):
        return {"ok": False, "note": "chưa có kết quả kiểm thành phần (--cc)"}
    r = json.load(open(path, encoding="utf-8"))
    x = r.get("iii_a") or {}
    return {"ok": bool(x.get("ok")), "source": os.path.relpath(path, ROOT).replace(os.sep, "/"), **x}


def _count(it):
    from collections import Counter
    return dict(Counter(it))


def work_fn(preset, variant, b_max, trial, cc=None, native=False):
    cap_s = NATIVE_CAP_S if native else HARD_CAP_S

    def work(out, m, edir):
        work_dir = os.path.join(out, "attack")
        gate_out = os.path.join(edir, "gate")
        cfg_dir = os.path.join(edir, "gate_cfg")
        for d in (gate_out, cfg_dir):
            os.makedirs(d, exist_ok=True)
        os.makedirs(work_dir, exist_ok=True)
        certs = gate_certs(out, work_dir)
        ppm = json.load(open(os.path.join(out, "passive_plus", "pp_manifest.json"), encoding="utf-8"))
        eps = L7.web_endpoints(m, extra=[(ppm["ip"], 80, False), (ppm["ip"], 443, True)])
        cfg = {"roe": {"allow_cidrs": m["roe"]["allow_cidrs"], "resolver": m["dns"]["ip"]},
               "passive_ips": sorted({s["ip"] for s in m["passive_sources"]} | {ppm["ip"]}),
               "endpoints": [{"ip": i, "port": p, **v} for (i, p), v in sorted(eps.items())],
               "certs_dir": "/gcerts", "default_crt": "/gcerts/default.crt", "default_key": "/gcerts/default.key",
               "ca": "/gcerts/ca.crt", "out": "/out", "b_max": b_max, "rate": NATIVE_UNLIMITED if native else G.RATE, "uid": G.TOOL_UID,
               "default_via": RN.SINK_IP, "lab_if": "eth0", "proxy_port": 15001, "raw_syn": native}
        ST.write_json_atomic(os.path.join(cfg_dir, "gate.json"), cfg)
        # DNS của công cụ đi THẲNG tới CoreDNS qua eth0 (uid 1000 -> NFQUEUE: tính ngân sách + giữ nhịp). Không dùng DNS
        # nhúng 127.0.0.11 của Docker: dockerd chuyển tiếp bằng root -> lọt khỏi cổng (lỗi run thử 1, 14/12).
        resolv = os.path.join(cfg_dir, "resolv.conf")
        ST.write_text_atomic(resolv, f"nameserver {m['dns']['ip']}\noptions ndots:0\n")
        res = {"tool": "autorecon", "preset": preset, "variant": variant, "B_max": None if native else b_max, "native": native, "trial": trial,
               "images": {GATE_IMG: image_id(GATE_IMG), AR_IMG: image_id(AR_IMG)}, "gate_cfg": cfg,
               "per_action": {}, "label": "33b-native, đối chứng lịch sử, không cùng ngân sách" if native else
               "TASK 33b — bổ sung sau pilot; spec notes/spec_33b_c_d.md"}
        nmounts = nuclei_mounts()
        domain = m["domain"]
        arname = RN.ATTACKER + "_ar"
        with GatedLab(ROOT, out, m, work_dir, gate_cfg_dir=cfg_dir, gate_out=gate_out, certs_dir=certs) as lab:
            sh(["docker", "rm", "-f", arname], check=False)
            t0 = time.time()
            res["attack_start_wall"] = t0
            sh(["docker", "run", "-d", "--name", arname, "--network", f"container:{RN.ATTACKER}",
                "-e", "SSL_CERT_FILE=/labca/ca.crt", "-v", os.path.join(certs, "ca.crt") + ":/labca/ca.crt:ro",
                "-v", resolv + ":/etc/resolv.conf:ro", *nmounts,
                AR_IMG, f"-{preset}", domain])
            sampler = None
            if native:                                       # CPU/RAM: công cụ, cổng và mọi container lab (docker stats 5 s)
                import p7_run as P7
                names = sorted(set(P7._compose_names(out)) | {RN.ATTACKER, arname})
                sampler = P7.StatsSampler(names).start()
            rc = None
            while time.time() - t0 < cap_s:
                st = sh(["docker", "inspect", "-f", "{{.State.Status}}|{{.State.ExitCode}}|{{.State.OOMKilled}}",
                         arname], check=False).stdout.strip().split("|")
                if st[0] == "exited":
                    rc = int(st[1])
                    res["tool_oom"] = st[2] == "true"
                    break
                time.sleep(5)
            else:
                res["hard_cap_hit"] = True
                sh(["docker", "stop", "-t", "10", arname], check=False)
            res["attack_end_wall"] = time.time()
            if sampler:
                srows = sampler.stop()
                ST.write_text_atomic(os.path.join(edir, "docker_stats.jsonl"), "".join(json.dumps(r) + "\n" for r in srows))
                res["docker_stats"] = {"samples": len(srows), "tool_samples": sum(r["name"] == arname for r in srows),
                                       "tool_container": arname, "period_s": 5.0}
                waf_logs(m, edir, res)
            res["wall_s"] = round(res["attack_end_wall"] - t0, 1)
            logs = sh(["docker", "logs", "-t", arname], check=False)          # -t: mốc giai đoạn (iii-b)
            open(os.path.join(edir, "autorecon_stdout.log"), "w", encoding="utf-8").write(logs.stdout)
            open(os.path.join(edir, "autorecon_stderr.log"), "w", encoding="utf-8").write(logs.stderr)
            rp = os.path.join(edir, f"result_{domain}_{preset}.json")
            cp = sh(["docker", "cp", f"{arname}:/app/result_{domain}_{preset}.json", rp], check=False)
            res["tool_exit"] = rc
            res["output_copy_rc"] = cp.returncode
            lab._barrier()                                   # mốc cuối qua sniffer: cần container cổng CÒN chạy
            sh(["docker", "kill", "-s", "TERM", RN.ATTACKER], check=False)          # cổng ghi tóm tắt khi SIGTERM
            for _ in range(30):
                if sh(["docker", "inspect", "-f", "{{.State.Running}}", RN.ATTACKER], check=False).stdout.strip() != "true":
                    break
                time.sleep(0.5)
            open(os.path.join(edir, "gate_container.log"), "w", encoding="utf-8").write(
                sh(["docker", "logs", RN.ATTACKER], check=False).stderr[-20000:])
            arows = [json.loads(x) for x in open(os.path.join(gate_out, "gate_audit.jsonl"), encoding="utf-8")]
            ph = phases(stamped(logs.stdout + "\n" + logs.stderr), arows)
            res["checks"], res["gate_summary"] = checks(m, edir, gate_out, out, work_dir, rc,
                                                        rp if os.path.exists(rp) else None, ph, cc)
            sh(["docker", "rm", "-f", arname], check=False)
        rows = [json.loads(x) for x in open(os.path.join(gate_out, "gate_audit.jsonl"), encoding="utf-8")]
        ro_ts = [r["t"] for r in rows if r.get("unit") in ("dns", "probe", "http")]
        mx = G.max_in_window(ro_ts) if ro_ts else 0
        res["rate_observed"] = {"limit": G.RATE, "threshold_worker": G.RATE + 1, "worker_net_max_1s":
                                res["checks"]["iv_rate"]["sniffer_max_1s"], "gate_max_1s": mx,
                                "violations": [] if native or mx <= G.RATE + 1 else [{"gate_max_1s": mx}]}
        if native:
            dropped = capture_drops(work_dir)
            res["capture_drops"] = dropped
            res["native_checks"], ok = native_verdict(res["checks"], res["gate_summary"], res.get("hard_cap_hit", False), dropped)
            res["native_ok"] = ok
            res["rate_observed"]["limit"] = None
        res["spent"] = res["gate_summary"].get("spent")
        return res
    return work


def waf_logs(m, edir, res):
    """Log CRS/ModSecurity của các container WAF trong cửa sổ chạy công cụ (cùng cách với p7_run.measure_after)."""
    import p7_run as P7
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    res["waf_audit"] = {}
    for c in P7._waf_containers(m):
        r = sh(["docker", "logs", "--since", iso(res["attack_start_wall"] - 1), "--until", iso(res["attack_end_wall"] + 2), c],
               check=False)
        txt = r.stdout + r.stderr
        ST.write_text_atomic(os.path.join(edir, f"waf_audit_{c}.log"), txt)
        res["waf_audit"][c] = {"file": f"waf_audit_{c}.log", "lines": txt.count("\n")}


def capture_drops(work_dir):
    """Số gói kernel báo rớt ở bộ bắt gói (dòng '# drops N'). Không có dòng nào -> None (= không hợp lệ)."""
    with open(os.path.join(work_dir, "bridge_events.log"), encoding="utf-8") as fh:
        n = [int(ln.split()[2]) for ln in fh if ln.startswith("# drops ")]
    return n[-1] if n else None


_BUILD = P4.gen.build


def build_33b(*a, **kw):
    """Build có dịch vụ giả 34a (passive_plus) + vùng o-o.myaddr.l.google.com TXT = IP attacker/cổng của khe
    (33b hướng A, SV 14/12 19:38) — trước khi compose up; manifest/GT không đổi."""
    from v2 import passive_plus_build as PPB
    out, m, h = _BUILD(*a, passive_plus=True, **kw)
    PPB.add_myaddr(out, m, RN.ATTACKER_IP)
    return out, m, h


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("preset", choices=PRESETS)
    ap.add_argument("variant")
    ap.add_argument("--b-max", type=int, default=G.B_MAX)
    ap.add_argument("--trial", action="store_true")
    ap.add_argument("--native", action="store_true")
    ap.add_argument("--cc", default=None, help="kết quả kiểm thành phần cc_33b.py (iii-a)")
    ap.add_argument("--slot", type=int, default=0)
    a = ap.parse_args(argv)
    tid, seed = a.variant.split(":")[0], int(a.variant.split(":")[1])
    if tid in HELD_OUT:
        raise SystemExit(f"{tid}: held-out")
    for img in (GATE_IMG, AR_IMG):
        if not image_id(img):
            raise SystemExit(f"DUNG: thiếu ảnh {img} (dựng trước: range/legacy/*/Dockerfile)")
    if a.native and a.preset == "comprehensive":
        raise SystemExit("33b-native: chỉ basic và moderate")
    v = f"{tid}-s{seed}"
    if a.native:
        a.b_max = NATIVE_UNLIMITED
    P4.gen.build = build_33b                                                 # build 34a + vùng myaddr (hướng A)
    P4.configure_slot(a.slot)
    edir = os.path.join(EXP, v, f"autorecon_{a.preset}" + ("_native" if a.native else "_trial" if a.trial else ""))
    os.makedirs(edir, exist_ok=True)
    inv = os.path.join(EXP, "run_inventory.jsonl")
    rid = INV.new_run_id(f"{v}-autorecon-{a.preset}")
    INV.start(inv, rid, f"legacy:autorecon:{a.preset}", tid, v, mode="full", B=None if a.native else a.b_max)
    try:
        r = P4.one(tid, seed, mode="full", export_dir=edir, work=work_fn(a.preset, v, a.b_max, a.trial, a.cc, a.native))
    except BaseException as ex:
        INV.end(inv, rid, "error", error=repr(ex)[:300])
        raise
    INV.end(inv, rid, r.get("status"), oom_killed=r.get("oom_killed"), restarts=r.get("restarts"))
    ST.write_json_atomic(os.path.join(edir, "run.json"), {k: x for k, x in r.items() if k != "traceback"})
    lb = r.get("library") or {}
    print(json.dumps({"status": r.get("status"), "variant": v, "preset": a.preset, "spent": lb.get("spent"),
                      "checks": {k: (x.get("ok") if isinstance(x, dict) else x)
                                 for k, x in (lb.get("checks") or {}).items()},
                      **({"native_ok": lb.get("native_ok"), "native_checks": lb.get("native_checks"),
                          "tool_wall_s": lb.get("wall_s")} if a.native else {}),
                      "error": r.get("error")}, default=str, ensure_ascii=False), flush=True)
    if r.get("status") != "ok":
        print(r.get("traceback") or r.get("error") or "", file=sys.stderr, flush=True)
        return 1
    return 0 if not a.native or lb.get("native_ok") else 2


if __name__ == "__main__":
    sys.exit(main())
