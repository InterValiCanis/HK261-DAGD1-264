import os, shutil, ipaddress, yaml
from loader import load_spec

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")

_IMAGE     = {"nginx": "nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10",
              "apache": "httpd@sha256:070da7661f0be8a05430b2c125c0cde9e53176b4048c813024021969a0e3893c"}
_IMAGE_WAF = {"nginx": "owasp/modsecurity-crs@sha256:7698c48a41a43138ae317feeec964d1515b861cc1d9e50617bc1cdfe9f314e1d",
              "apache": "owasp/modsecurity-crs@sha256:e387db49158de654328b5cc5eff9588ff03131d9b081ddfae29a953ecf92b66a"}
_DOCROOT   = {"nginx": "/usr/share/nginx/html", "apache": "/usr/local/apache2/htdocs"}
_COREDNS   = "coredns/coredns@sha256:9caabbf6238b189a65d0d6e6ac138de60d6a1c419e5a341fbbb7c78382559c6e"
_SURICATA  = "jasonish/suricata@sha256:b76d6bc42a572757d01b9289f1da250c6414ae69183505f694f75cd14025129f"
_ZEEK      = "zeek/zeek@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0"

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

def _nginx_conf(soft404, rate_rpm):
    head, rl = "", ""
    if rate_rpm:
        head = (f"limit_req_zone $binary_remote_addr zone=rl:10m rate={rate_rpm}r/m;\n"
                "limit_req_status 429;\n")
        rl = "    limit_req zone=rl burst=5 nodelay;\n"
    if soft404:
        loc = ('    location / { try_files $uri $uri/ @soft404; }\n'
               '    location @soft404 { default_type text/html; return 200 "soft-404\\n"; }\n')
    else:
        loc = "    location / { try_files $uri $uri/ =404; }\n"
    return (head + "server {\n    listen 80;\n    server_name _;\n"
            "    root /usr/share/nginx/html;\n    index index.html;\n" + rl + loc + "}\n")

def write_webroots(spec, build_dir, soft404):
    for domain in spec["domains"]:
        for sd in domain["subdomains"]:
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
            if soft404 or rate_rpm or waf:
                with open(os.path.join(conf_dir, f"{sd['name']}.conf"), "w", encoding="utf-8") as fh:
                    fh.write(_nginx_conf(soft404, rate_rpm))

_LOCAL_RULES = (
    'alert tcp any any -> any 80 (msg:"RANGE tcp syn to 80"; flags:S; '
    'sid:1000002; rev:1;)\n'
)

def write_suricata(build_dir):
    rdir = os.path.join(build_dir, "suricata", "rules")
    ldir = os.path.join(build_dir, "suricata", "logs")
    os.makedirs(rdir, exist_ok=True)
    os.makedirs(ldir, exist_ok=True)
    with open(os.path.join(rdir, "local.rules"), "w", encoding="utf-8") as fh:
        fh.write(_LOCAL_RULES)

def write_zeek(build_dir):
    ldir = os.path.join(build_dir, "zeek", "logs")
    os.makedirs(ldir, exist_ok=True)

def write_dns(spec, build_dir, wildcard):
    dns_dir = os.path.join(build_dir, "dns")
    os.makedirs(dns_dir, exist_ok=True)
    dns_ip = _dns_ip(spec["network"])
    blocks = []
    for domain in spec["domains"]:
        dn = domain["name"]
        zone = [f"$ORIGIN {dn}.", "$TTL 60",
                f"@ IN SOA ns.{dn}. admin.{dn}. (1 7200 3600 1209600 60)",
                f"@ IN NS ns.{dn}.",
                f"ns IN A {dns_ip}"]
        for sd in domain["subdomains"]:
            zone.append(f'{sd["name"]} IN A {sd["ip"]}')
        if wildcard:
            zone.append(f'* IN A {domain["subdomains"][0]["ip"]}')
        with open(os.path.join(dns_dir, dn + ".zone"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(zone) + "\n")
        blocks.append(f"{dn}:53 {{\n    file /etc/coredns/{dn}.zone\n    errors\n    log\n}}")
    with open(os.path.join(dns_dir, "Corefile"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(blocks) + "\n")

def build_compose(spec):
    quirks = spec.get("quirks", {})
    soft404 = quirks.get("soft_404", False)
    dns_ip = _dns_ip(spec["network"])
    services = {"dns": {"image": _COREDNS, "container_name": "range_dns",
                        "command": ["-conf", "/etc/coredns/Corefile"],
                        "volumes": ["./dns:/etc/coredns:ro"],
                        "networks": {"range_net": {"ipv4_address": dns_ip}}}}
    services["ids"] = {
        "image": _SURICATA, "container_name": "range_ids",
        "network_mode": "host",
        "cap_add": ["NET_ADMIN", "NET_RAW", "SYS_NICE"],
        "volumes": ["./suricata/rules:/rules:ro", "./suricata/logs:/var/log/suricata"],
        "command": ["--pcap=any", "-S", "/rules/local.rules", "-l", "/var/log/suricata",
                    f"net {spec['network']}"],
    }
    route_hex = "".join("%02X" % b for b in reversed(ipaddress.ip_network(spec["network"]).network_address.packed))
    zeek_cmd = ("IFACE=$$(awk '$$2==\"%s\"{print $$1; exit}' /proc/net/route); "
                "echo \"zeek iface=$$IFACE\"; "
                "cd /logs && exec zeek -i \"$$IFACE\" -C -f \"net %s\"") % (route_hex, spec["network"])
    services["zeek"] = {
        "image": _ZEEK, "container_name": "range_zeek",
        "network_mode": "host",
        "cap_add": ["NET_ADMIN", "NET_RAW"],
        "volumes": ["./zeek/logs:/logs"],
        "command": ["sh", "-c", zeek_cmd],
    }
    for domain in spec["domains"]:
        for sd in domain["subdomains"]:
            name, tech, waf = sd["name"], _svc0(sd)["tech"], _waf_of(sd)
            image = (_IMAGE_WAF if waf else _IMAGE)[tech]
            svc = {"image": image, "container_name": name, "expose": ["80"],
                   "volumes": [f"./www/{name}:{_DOCROOT[tech]}:ro"],
                   "dns": [dns_ip],
                   "networks": {"range_net": {"ipv4_address": sd["ip"]}}}
            if tech == "nginx" and (soft404 or _rate_of(sd) or waf):
                target = ("/etc/nginx/templates/conf.d/default.conf.template" if waf
                          else "/etc/nginx/conf.d/default.conf")
                svc["volumes"].append(f"./nginx/{name}.conf:{target}:ro")
            if tech == "apache" and soft404 and not waf:
                svc["command"] = ["httpd-foreground", "-c", "FallbackResource /soft404.html"]
            services[name] = svc
    return {"services": services,
            "networks": {"range_net": {"name": "range_net", "driver": "bridge",
                         "ipam": {"config": [{"subnet": spec["network"]}]}}}}

def generate(spec, build_dir=BUILD):
    quirks = spec.get("quirks", {})
    for sub in ("www", "dns", "nginx", "suricata/rules"):
        p = os.path.join(build_dir, sub)
        if os.path.exists(p):
            shutil.rmtree(p)
    os.makedirs(build_dir, exist_ok=True)
    write_webroots(spec, build_dir, quirks.get("soft_404", False))
    write_nginx_confs(spec, build_dir, quirks.get("soft_404", False))
    write_dns(spec, build_dir, quirks.get("wildcard_dns", False))
    write_suricata(build_dir)
    write_zeek(build_dir)
    with open(os.path.join(build_dir, "docker-compose.yml"), "w", encoding="utf-8") as fh:
        yaml.safe_dump(build_compose(spec), fh, sort_keys=False, default_flow_style=False)

if __name__ == "__main__":
    import sys
    name = sys.argv[1] if len(sys.argv) > 1 else "t01.yaml"
    topo = os.path.splitext(name)[0]
    spec = load_spec(os.path.join(HERE, "..", "spec", name))
    build_dir = os.path.join(HERE, "build", topo)
    generate(spec, build_dir)
    print("Da sinh range tai:", build_dir)