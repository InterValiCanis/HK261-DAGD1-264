"""TASK 34a: thêm 3 nguồn thụ động giả lập (crt.sh, Wayback CDX, RDAP) vào thư mục build của MỘT biến thể — chỉ khi
được yêu cầu (generate.build(..., passive_plus=True)). Manifest, GT và thư viện vòng 2 KHÔNG đổi: mọi thứ thêm vào nằm
ở build/<v>/passive_plus/, docker-compose.yml (1 service) và dns/ (vùng crt.sh, web.archive.org, bản ghi rdap.passive.lab).

DNS của lab trỏ crt.sh / web.archive.org / rdap.passive.lab về container này CHỈ trong mạng lab. Chứng chỉ ký bằng CA lab
(build/<v>/certs/ca.crt) — container công cụ cũ phải cài CA đó. Địa chỉ: IP nguồn CT + 1 (ngoài target_cidr).
"""
import hashlib
import ipaddress
import json
import os
import shutil

import yaml

from v2 import generate as G, passive_plus as PP

PYIMG = "python@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612"   # = reconf.lib.runner.PYIMG
HOSTS = ("crt.sh", "web.archive.org", "rdap.passive.lab")
HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(HERE))), "scripts", "passive_plus_server.py")


def pp_ip(m):
    ct = next(s for s in m["passive_sources"] if s["kind"] == "ct")
    return str(ipaddress.ip_address(ct["ip"]) + 1)


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read().replace(b"\r\n", b"\n")).hexdigest()


def _cert(out):
    cdir = os.path.join(out, "certs")
    if not os.path.exists(os.path.join(cdir, "ca.key")):
        raise RuntimeError("passive_plus cần CA lab (build với certs=True và có ít nhất 1 cert TLS)")
    pdir = os.path.join(out, "passive_plus")
    G._w(os.path.join(pdir, "pp.ext"), "subjectAltName=" + ",".join("DNS:" + h for h in HOSTS) +
         "\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n")
    G._ossl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "pp.key",
            "-out", "pp.csr", "-subj", "/CN=crt.sh", cwd=pdir)
    G._ossl("x509", "-req", "-in", "pp.csr", "-CA", os.path.join(cdir, "ca.crt"), "-CAkey", os.path.join(cdir, "ca.key"),
            "-set_serial", "4242", "-days", "397", "-extfile", "pp.ext", "-out", "pp.crt", cwd=pdir)
    for f in ("pp.csr", "pp.ext"):
        os.remove(os.path.join(pdir, f))
    shutil.copy(os.path.join(cdir, "ca.crt"), os.path.join(pdir, "lab-ca.crt"))


def _zone(origin, records, dns_ip):
    z = [f"$ORIGIN {origin}.", "$TTL 60", f"@ IN SOA ns.{origin}. admin.{origin}. (1 7200 3600 1209600 60)",
         f"@ IN NS ns.{origin}.", f"ns IN A {dns_ip}"]
    return "\n".join(z + [f"{lab} IN A {ip}" for lab, ip in records]) + "\n"


def _dns(out, m, ip):
    d = os.path.join(out, "dns")
    dns_ip = m["dns"]["ip"]
    G._w(os.path.join(d, "crt.sh.zone"), _zone("crt.sh", [("@", ip)], dns_ip))
    G._w(os.path.join(d, "web.archive.org.zone"), _zone("web.archive.org", [("@", ip)], dns_ip))
    pz = os.path.join(d, G.PASSIVE_DOMAIN + ".zone")
    with open(pz, encoding="utf-8") as f:
        txt = f.read()
    G._w(pz, txt + f"rdap IN A {ip}\n")
    cf = os.path.join(d, "Corefile")
    with open(cf, encoding="utf-8") as f:
        blocks = f.read().rstrip("\n")
    for z in ("crt.sh", "web.archive.org"):
        blocks += f"\n{z}:53 {{\n    file /etc/coredns/{z}.zone\n    errors\n    log\n}}"
    G._w(cf, blocks + "\n")


def _compose(out, m, ip):
    cf = os.path.join(out, "docker-compose.yml")
    with open(cf, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    sl = G.slot_of(m)
    name = sl.c("passive_plus")
    doc["services"][name] = {
        "image": PYIMG, "container_name": name, "restart": "no", "networks": {sl.net: {"ipv4_address": ip}},
        "ulimits": {"core": 1}, "cap_drop": list(G.CAP_DROP_LAB), "dns": [m["dns"]["ip"]],
        "volumes": ["./passive_plus:/pp:ro", "./logs/passive_plus:/logs"],
        "command": ["python", "/pp/passive_plus_server.py", "--data", "/pp/data.json", "--cert", "/pp/pp.crt",
                    "--key", "/pp/pp.key", "--log", "/logs/access.jsonl"]}
    os.makedirs(os.path.join(out, "logs", "passive_plus"), exist_ok=True)
    G._w(cf, yaml.safe_dump(doc, sort_keys=False, default_flow_style=False))
    return name


MYADDR = "o-o.myaddr.l.google.com"


def add_myaddr(out, m, client_ip):
    """TASK 33b hướng A (SV 14/12 19:38, bổ sung sau pilot; CHỈ build 33b, gọi từ scripts/p33b_run.py): vùng
    o-o.myaddr.l.google.com với TXT = IP client (mô phỏng hành vi resolver công cộng mà Amass v4 dùng để kiểm ECS lúc khởi
    động; thiếu -> Amass loại mọi resolver -> Auto-Recon log.Fatalf). Manifest, GT, thư viện không đổi."""
    d = os.path.join(out, "dns")
    z = [f"$ORIGIN {MYADDR}.", "$TTL 60", f"@ IN SOA ns.{MYADDR}. admin.{MYADDR}. (1 7200 3600 1209600 60)",
         f"@ IN NS ns.{MYADDR}.", f"ns IN A {m['dns']['ip']}", f'@ IN TXT "{client_ip}"']
    G._w(os.path.join(d, MYADDR + ".zone"), "\n".join(z) + "\n")
    cf = os.path.join(d, "Corefile")
    with open(cf, encoding="utf-8") as f:
        blocks = f.read().rstrip("\n")
    if f"\n{MYADDR}:53 {{" not in blocks:
        blocks += f"\n{MYADDR}:53 {{\n    file /etc/coredns/{MYADDR}.zone\n    errors\n    log\n}}"
    G._w(cf, blocks + "\n")
    return {"zone": MYADDR, "txt": client_ip, "label": "33b hướng A (SV 14/12 19:38), bổ sung sau pilot"}


def add_to_build(out, m):
    """-> mô tả (ghi build/<v>/passive_plus/pp_manifest.json): ip, container, sha256 dữ liệu + mã (mã băm v2+passive)."""
    with open(os.path.join(out, "ct", "www", G.CT_PATH.lstrip("/")), encoding="utf-8") as f:
        ct = json.load(f)["entries"]
    pdir = os.path.join(out, "passive_plus")
    os.makedirs(pdir, exist_ok=True)
    G._w(os.path.join(pdir, "data.json"), json.dumps(PP.dataset(m, ct, m.get("pdns")), indent=1, ensure_ascii=False)
         + "\n")
    shutil.copy(os.path.join(HERE, "passive_plus.py"), os.path.join(pdir, "passive_plus.py"))
    shutil.copy(SERVER, os.path.join(pdir, "passive_plus_server.py"))
    _cert(out)
    ip = pp_ip(m)
    _dns(out, m, ip)
    name = _compose(out, m, ip)
    desc = {"label": "v2+passive (TASK 34a, bổ sung sau pilot; không dùng trong số liệu GĐ1)", "ip": ip,
            "container": name, "hosts": list(HOSTS),
            "sha256": {f: _sha(os.path.join(pdir, f)) for f in ("data.json", "passive_plus.py", "passive_plus_server.py")}}
    desc["passive_plus_sha256"] = hashlib.sha256(json.dumps(desc["sha256"], sort_keys=True).encode()).hexdigest()
    G._w(os.path.join(pdir, "pp_manifest.json"), json.dumps(desc, indent=1, ensure_ascii=False) + "\n")
    return desc
