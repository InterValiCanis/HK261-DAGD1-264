import os, shutil, ipaddress, hashlib, tarfile, yaml
from loader import load_spec

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")

_IMAGE     = {"nginx": "nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10",
              "apache": "httpd@sha256:070da7661f0be8a05430b2c125c0cde9e53176b4048c813024021969a0e3893c"}
_IMAGE_WAF = {"nginx": "owasp/modsecurity-crs@sha256:7698c48a41a43138ae317feeec964d1515b861cc1d9e50617bc1cdfe9f314e1d",
              "apache": "owasp/modsecurity-crs@sha256:e387db49158de654328b5cc5eff9588ff03131d9b081ddfae29a953ecf92b66a"}
_DOCROOT   = {"nginx": "/usr/share/nginx/html", "apache": "/usr/local/apache2/htdocs"}
# NL1: httpd mac dinh bat Indexes -> docroot khong co index.html se lo "Index of /" (endpoint ngoai GT).
_APACHE_NOINDEX = '<Directory "/usr/local/apache2/htdocs">\n    Options -Indexes\n</Directory>\n'
_COREDNS   = "coredns/coredns@sha256:9caabbf6238b189a65d0d6e6ac138de60d6a1c419e5a341fbbb7c78382559c6e"
_SURICATA  = "jasonish/suricata@sha256:b76d6bc42a572757d01b9289f1da250c6414ae69183505f694f75cd14025129f"
_ZEEK      = "zeek/zeek@sha256:0e2627b9cdad9a3c6f130f67693f79da822cfff61d7c995b575d104454f0f070"  # 6.0.4 LTS (con policy/misc/scan.zeek; xem range/catalog/defense_changelog.md)
# ET Open (Suricata 7.0.7) tai ngay 2026-12-06, ghim sha256; luat KHONG sua, chi noi file.
ET_OPEN_TAR    = os.path.join(HERE, "..", "rules", "et-open", "emerging.rules.tar.gz")
ET_OPEN_SHA256 = "314652ab080d3116c87dabbc68bf31f716b28add6377b8fb09e79cbfe62e442c"

def _dns_ip(network):
    return str(ipaddress.ip_network(network).network_address + 53)

def _page(fqdn, path):
    return f"<!doctype html>\n<title>{fqdn}{path}</title>\n<h1>{fqdn}{path}</h1>\n"

def _dest_file(root, path):
    rel = path.strip("/")
    if rel == "":
        return os.path.join(root, "index.html")
    if "." in rel.split("/")[-1]:
        return os.path.join(root, rel)
    return os.path.join(root, rel, "index.html")

def _svc0(sd): return sd["services"][0]
def _rate_of(sd): return _svc0(sd).get("rate_limit_rpm")
def _waf_of(sd): return _svc0(sd).get("waf", False)

def _ports(sd):
    seen = []
    for svc in sd["services"]:
        if svc["port"] not in seen: seen.append(svc["port"])
    return seen

def _is_proxy(sd): return any("proxy_pass" in s for s in sd["services"])

def _host_ip(spec, name):
    for d in spec["domains"]:
        for sd in d["subdomains"]:
            if sd["name"] == name: return sd["ip"]
    return None

def _nginx_conf(soft404, rate_rpm, ports):
    head, rl = "", ""
    listens = "".join(f"    listen {p};\n" for p in ports)
    if rate_rpm:
        head = (f"limit_req_zone $binary_remote_addr zone=rl:10m rate={rate_rpm}r/m;\n"
                "limit_req_status 429;\n")
        rl = "    limit_req zone=rl burst=5 nodelay;\n"
    if soft404:
        loc = ('    location / { try_files $uri $uri/ @soft404; }\n'
               '    location @soft404 { default_type text/html; return 200 "soft-404\\n"; }\n')
    else:
        loc = "    location / { try_files $uri $uri/ =404; }\n"
    return (head + "server {\n" + listens + "    server_name _;\n"
            "    root /usr/share/nginx/html;\n    index index.html;\n" + rl + loc + "}\n")

def write_webroots(spec, build_dir, soft404):
    for domain in spec["domains"]:
        for sd in domain["subdomains"]:
            if _is_proxy(sd): continue
            fqdn = f"{sd['name']}.{domain['name']}"
            root = os.path.join(build_dir, "www", sd["name"])
            os.makedirs(root, exist_ok=True)
            for svc in sd.get("services", []):
                for path in svc.get("endpoints", []):
                    fp = _dest_file(root, path)
                    os.makedirs(os.path.dirname(fp), exist_ok=True)
                    with open(fp, "w", encoding="utf-8") as fh:
                        fh.write(_page(fqdn, path))
            if soft404 and _svc0(sd)["tech"] == "apache":
                with open(os.path.join(root, "soft404.html"), "w", encoding="utf-8") as fh:
                    fh.write("<!doctype html><title>soft-404</title>soft-404\n")

def write_nginx_confs(spec, build_dir, soft404):
    conf_dir = os.path.join(build_dir, "nginx")
    os.makedirs(conf_dir, exist_ok=True)
    for domain in spec["domains"]:
        for sd in domain["subdomains"]:
            if _svc0(sd)["tech"] != "nginx":
                continue
            rate_rpm, waf = _rate_of(sd), _waf_of(sd)
            ports = _ports(sd)
            if soft404 or rate_rpm or waf or len(ports) > 1:
                with open(os.path.join(conf_dir, f"{sd['name']}.conf"), "w", encoding="utf-8") as fh:
                    fh.write(_nginx_conf(soft404, rate_rpm, ports))

def write_proxy_confs(spec, build_dir):
    conf_dir = os.path.join(build_dir, "nginx"); os.makedirs(conf_dir, exist_ok=True)
    for domain in spec["domains"]:
        for sd in domain["subdomains"]:
            if not _is_proxy(sd): continue
            svc = next(s for s in sd["services"] if "proxy_pass" in s)
            bip = _host_ip(spec, svc["proxy_pass"])
            conf = (f'server {{\n    listen 80;\n    server_name _;\n'
                    f'    proxy_hide_header Server;\n'
                    f'    add_header X-Cache "HIT" always;\n'
                    f'    location / {{\n'
                    f'        proxy_pass http://{bip}:80;\n'
                    f'        proxy_set_header Host $host;\n'
                    f'    }}\n}}\n')
            with open(os.path.join(conf_dir, f"{sd['name']}.conf"), "w", encoding="utf-8") as fh:
                fh.write(conf)

_LOCAL_RULES = (
    'alert tcp any any -> any 80 (msg:"RANGE tcp syn to 80"; flags:S; '
    'sid:1000002; rev:1;)\n'
    'alert tcp any any -> 10.10.0.0/24 [22,23,3306,3389,8443] '
    '(msg:"RANGE scan: SYN to non-web port"; flags:S; sid:1000003; rev:1;)\n'
)

def write_suricata(build_dir, et_open=False, target_cidr="10.10.0.0/24"):
    """target_cidr: pham vi luat local (theo khe; mac dinh khe 0 nhu cu)."""
    local = _LOCAL_RULES.replace("10.10.0.0/24", target_cidr)
    rdir = os.path.join(build_dir, "suricata", "rules")
    ldir = os.path.join(build_dir, "suricata", "logs")
    os.makedirs(rdir, exist_ok=True)
    os.makedirs(ldir, exist_ok=True)
    with open(os.path.join(rdir, "local.rules"), "w", encoding="utf-8") as fh:
        fh.write(local)
    if not et_open:
        return
    with open(ET_OPEN_TAR, "rb") as fh:
        if hashlib.sha256(fh.read()).hexdigest() != ET_OPEN_SHA256:
            raise SystemExit("ET Open tarball khong khop sha256 da ghim")
    with tarfile.open(ET_OPEN_TAR) as tf:
        members = {m.name: m for m in tf.getmembers() if m.isfile()}
        rules = sorted(n for n in members if n.startswith("rules/") and n.endswith(".rules"))
        # Suricata chi nhan 1 -S: noi local + toan bo file ET nguyen ven (luat bi comment san van tat)
        with open(os.path.join(rdir, "all.rules"), "wb") as out:
            out.write(local.encode("utf-8"))
            for n in rules:
                out.write(tf.extractfile(members[n]).read())
        with open(os.path.join(rdir, "classification.config"), "wb") as out:
            out.write(tf.extractfile(members["rules/classification.config"]).read())

def write_zeek(build_dir):
    ldir = os.path.join(build_dir, "zeek", "logs")
    os.makedirs(ldir, exist_ok=True)

def write_dns(spec, build_dir, wildcard):
    dns_dir = os.path.join(build_dir, "dns")
    os.makedirs(dns_dir, exist_ok=True)
    blocks = []
    for domain in spec["domains"]:
        dn = domain["name"]
        zone = [f"$ORIGIN {dn}.", "$TTL 60",
                f"@ IN SOA ns.{dn}. admin.{dn}. (1 7200 3600 1209600 60)",
                f"@ IN NS ns.{dn}."]
        for sd in domain["subdomains"]:
            zone.append(f'{sd["name"]} IN A {sd["ip"]}')
        if wildcard:
            zone.append(f'* IN A {domain["subdomains"][0]["ip"]}')
        with open(os.path.join(dns_dir, dn + ".zone"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(zone) + "\n")
        blocks.append(f"{dn}:53 {{\n    file /etc/coredns/{dn}.zone\n    errors\n    log\n}}")
    with open(os.path.join(dns_dir, "Corefile"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(blocks) + "\n")

def sensor_services(network, et_open=False, names=("range_ids", "range_zeek"), suricata=True, zeek=True):
    """Suricata (+ET Open) va Zeek, network_mode host, bat goi tren bridge cua `network`. Dung chung v1/v2.
    names: ten container (theo khe); suricata/zeek=False: bo cam bien do (che do ceiling)."""
    spec = {"network": network}
    services = {}
    services["ids"] = {
        "image": _SURICATA, "container_name": names[0],
        "network_mode": "host",
        # SYS_NICE bo (P9): Suricata khoi dong + bat goi khong can (exports/p4/diag/suricata_nice_check.json)
        "cap_add": ["NET_ADMIN", "NET_RAW"],
        "volumes": ["./suricata/rules:/rules:ro", "./suricata/logs:/var/log/suricata"],
        "command": ["--pcap=any", "-S", "/rules/local.rules", "-l", "/var/log/suricata",
                    f"net {spec['network']}"],
    }
    if et_open:
        # Ke tan cong nam trong cung /24 voi server -> EXTERNAL_NET=any de luat $EXTERNAL_NET->$HOME_NET ap dung.
        services["ids"]["command"] = ["--pcap=any", "-S", "/rules/all.rules", "-l", "/var/log/suricata",
                                      "--set", "classification-file=/rules/classification.config",
                                      "--set", f"vars.address-groups.HOME_NET=[{spec['network']}]",
                                      "--set", "vars.address-groups.EXTERNAL_NET=any",
                                      f"net {spec['network']}"]
    route_hex = "".join("%02X" % b for b in reversed(ipaddress.ip_network(spec["network"]).network_address.packed))
    zeek_cmd = ("IFACE=$$(awk '$$2==\"%s\"{print $$1; exit}' /proc/net/route); "
                "echo \"zeek iface=$$IFACE\"; "
                "cd /logs && exec zeek -i \"$$IFACE\" -C -f \"net %s\" misc/scan") % (route_hex, spec["network"])
    services["zeek"] = {
        "image": _ZEEK, "container_name": names[1],
        "network_mode": "host",
        "cap_add": ["NET_ADMIN", "NET_RAW"],
        "volumes": ["./zeek/logs:/logs"],
        "command": ["sh", "-c", zeek_cmd],
    }
    if not suricata:
        del services["ids"]
    if not zeek:
        del services["zeek"]
    return services

def build_compose(spec, et_open=False, detect_pl=None):
    quirks = spec.get("quirks", {})
    soft404 = quirks.get("soft_404", False)
    dns_ip = _dns_ip(spec["network"])
    services = {"dns": {"image": _COREDNS, "container_name": "range_dns",
                        "command": ["-conf", "/etc/coredns/Corefile"],
                        "volumes": ["./dns:/etc/coredns:ro"],
                        "networks": {"range_net": {"ipv4_address": dns_ip}}}}
    services.update(sensor_services(spec["network"], et_open))
    for domain in spec["domains"]:
        for sd in domain["subdomains"]:
            name = sd["name"]
            if _is_proxy(sd):
                services[name] = {"image": _IMAGE["nginx"], "container_name": name, "expose": ["80"],
                                  "volumes": [f"./nginx/{name}.conf:/etc/nginx/conf.d/default.conf:ro"],
                                  "dns": [dns_ip],
                                  "networks": {"range_net": {"ipv4_address": sd["ip"]}}}
                continue
            tech, waf = _svc0(sd)["tech"], _waf_of(sd)
            image = (_IMAGE_WAF if waf else _IMAGE)[tech]
            ports = _ports(sd)
            svc = {"image": image, "container_name": name, "expose": [str(p) for p in ports],
                   "volumes": [f"./www/{name}:{_DOCROOT[tech]}:ro"],
                   "dns": [dns_ip],
                   "networks": {"range_net": {"ipv4_address": sd["ip"]}}}
            if tech == "nginx" and (soft404 or _rate_of(sd) or waf or len(ports) > 1):
                target = ("/etc/nginx/templates/conf.d/default.conf.template" if waf
                          else "/etc/nginx/conf.d/default.conf")
                svc["volumes"].append(f"./nginx/{name}.conf:{target}:ro")
            if waf and detect_pl:
                # CRS v4: chan theo PL1 (hanh vi ke tan cong khong doi), PHAT HIEN toi PL detect_pl de do song song.
                svc["environment"] = {"BLOCKING_PARANOIA": "1", "DETECTION_PARANOIA": str(detect_pl)}
            if tech == "apache" and not waf:
                cmd = ["httpd-foreground"]
                for p in ports:
                    if p != 80: cmd += ["-c", f"Listen {p}"]
                if soft404: cmd += ["-c", "FallbackResource /soft404.html"]
                else:
                    svc["volumes"].append("./apache/noindex.conf:/usr/local/apache2/conf/extra/noindex.conf:ro")
                    cmd += ["-c", "Include conf/extra/noindex.conf"]
                if len(cmd) > 1: svc["command"] = cmd
            services[name] = svc
    return {"services": services,
            # internal: true -> container khong co default route; ke ca redirect toi IP literal cung khong ra Internet.
            "networks": {"range_net": {"name": "range_net", "driver": "bridge", "internal": True,
                         "ipam": {"config": [{"subnet": spec["network"]}]}}}}

def generate(spec, build_dir=BUILD, et_open=False, detect_pl=None):
    quirks = spec.get("quirks", {})
    for sub in ("www", "dns", "nginx", "suricata/rules", "apache"):
        p = os.path.join(build_dir, sub)
        if os.path.exists(p):
            shutil.rmtree(p)
    os.makedirs(build_dir, exist_ok=True)
    write_webroots(spec, build_dir, quirks.get("soft_404", False))
    os.makedirs(os.path.join(build_dir, "apache"), exist_ok=True)
    with open(os.path.join(build_dir, "apache", "noindex.conf"), "w", encoding="utf-8") as fh:
        fh.write(_APACHE_NOINDEX)
    write_nginx_confs(spec, build_dir, quirks.get("soft_404", False))
    write_proxy_confs(spec, build_dir)
    write_dns(spec, build_dir, quirks.get("wildcard_dns", False))
    write_suricata(build_dir, et_open)
    write_zeek(build_dir)
    with open(os.path.join(build_dir, "docker-compose.yml"), "w", encoding="utf-8") as fh:
        yaml.safe_dump(build_compose(spec, et_open, detect_pl), fh, sort_keys=False, default_flow_style=False)

if __name__ == "__main__":
    import sys
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    et_open = "--et-open" in sys.argv
    detect_pl = next((int(a.split("=", 1)[1]) for a in sys.argv if a.startswith("--crs-detect-pl=")), None)
    name = args[0] if args else "t01.yaml"
    topo = os.path.splitext(name)[0]
    spec = load_spec(os.path.join(HERE, "..", "spec", name))
    build_dir = os.path.join(HERE, "build", topo)
    generate(spec, build_dir, et_open, detect_pl)
    print("Da sinh range tai:", build_dir)