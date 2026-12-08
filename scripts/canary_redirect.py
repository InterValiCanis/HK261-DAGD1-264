"""Thu canary redirect TRONG LAB (khong ra Internet).

range_net (internal, 10.10.0.0/16) chua:
  - redir.example.lab  (10.10.0.20, trong scope): moi request -> 302 Location: http://10.10.9.9/   (IP literal)
  - redir2.example.lab (10.10.0.21, trong scope): moi request -> 302 Location: http://canary.evil.test/
  - canary (10.10.9.9, canary.evil.test): NGOAI allowlist (scope = example.lab + 10.10.0.0/24) nhung VAN TOI DUOC,
    ghi log moi request.
Chay 4 adapter HTTP qua Gateway vao 2 host redirect; yeu cau canary nhan 0 request.
Doi chung duong (cuoi cung): httpx -fr goi THANG (khong qua adapter) -> canary phai nhan >= 1 request,
chung minh canary toi duoc va phep thu co do nhay. Chay: python scripts/canary_redirect.py"""
import os, subprocess, sys, time, yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
from reconf.schema import Action
from reconf.gateway.gateway import Gateway
from reconf.wet_slice import load_wordlist
from reconf.actions.http_probe import run_http_probe, run_content_discovery, HTTPX_IMAGE
from reconf.actions.nuclei import run_nuclei, NUCLEI_IMAGE

BUILD = os.path.join(ROOT, "range", "gen", "build", "canary")
NGINX = "nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"
COREDNS = "coredns/coredns@sha256:9caabbf6238b189a65d0d6e6ac138de60d6a1c419e5a341fbbb7c78382559c6e"
CANARY_IP, DNS_IP = "10.10.9.9", "10.10.0.53"
ENV = {"resolver": DNS_IP, "network": "range_net"}
TEMPLATES = os.path.abspath(os.path.join(ROOT, "range", "nuclei", "templates"))


def _w(rel, text):
    p = os.path.join(BUILD, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def build():
    redir = lambda loc: f"server {{ listen 80; listen 8080; server_name _; location / {{ return 302 {loc}; }} }}\n"
    _w("nginx/redir.conf", redir(f"http://{CANARY_IP}/"))
    _w("nginx/redir2.conf", redir("http://canary.evil.test/"))
    _w("nginx/canary.conf", "server { listen 80; server_name _; access_log /dev/stdout; "
                            "location / { return 200 'canary\\n'; } }\n")
    _w("dns/Corefile", "example.lab:53 {\n    file /etc/coredns/example.lab.zone\n}\n"
                       "evil.test:53 {\n    file /etc/coredns/evil.test.zone\n}\n")
    soa = "@ IN SOA ns.{0}. admin.{0}. (1 7200 3600 1209600 60)\n@ IN NS ns.{0}.\n"
    _w("dns/example.lab.zone", "$ORIGIN example.lab.\n$TTL 60\n" + soa.format("example.lab")
       + "redir IN A 10.10.0.20\nredir2 IN A 10.10.0.21\n")
    _w("dns/evil.test.zone", "$ORIGIN evil.test.\n$TTL 60\n" + soa.format("evil.test") + f"canary IN A {CANARY_IP}\n")
    svc = lambda name, ip, conf: {"image": NGINX, "container_name": name, "networks": {"range_net": {"ipv4_address": ip}},
                                  "volumes": [f"./nginx/{conf}:/etc/nginx/conf.d/default.conf:ro"]}
    compose = {"services": {
        "dns": {"image": COREDNS, "container_name": "range_dns", "command": ["-conf", "/etc/coredns/Corefile"],
                "volumes": ["./dns:/etc/coredns:ro"], "networks": {"range_net": {"ipv4_address": DNS_IP}}},
        "redir": svc("redir", "10.10.0.20", "redir.conf"),
        "redir2": svc("redir2", "10.10.0.21", "redir2.conf"),
        "canary": svc("canary", CANARY_IP, "canary.conf")},
        "networks": {"range_net": {"name": "range_net", "driver": "bridge", "internal": True,
                                   "ipam": {"config": [{"subnet": "10.10.0.0/16"}]}}}}
    _w("docker-compose.yml", yaml.safe_dump(compose, sort_keys=False))


def dc(*args):
    return subprocess.run(["docker", "compose", "-f", os.path.join(BUILD, "docker-compose.yml"), *args],
                          capture_output=True, text=True)


def canary_log():
    p = subprocess.run(["docker", "logs", "canary"], capture_output=True, text=True)
    return [l for l in p.stdout.splitlines() if '"' in l and "HTTP/" in l]


def actions(host):
    a = lambda name, adapter, img, t, **p: Action(name=name, adapter=adapter, target=host, params={**ENV, **p},
                                                  tool_digest=img, timeout_s=t)
    return [("http_probe", a("http_probe", "httpx", HTTPX_IMAGE, 30, port=80)),
            ("naabu_httpx", a("http_probe", "httpx", HTTPX_IMAGE, 30, port=8080)),
            ("content_discovery", a("content_discovery", "httpx", HTTPX_IMAGE, 120,
                                    wordlist=load_wordlist("content_discovery.txt"), rate_per_min=600)),
            ("nuclei", a("nuclei", "nuclei", NUCLEI_IMAGE, 60, templates_dir=TEMPLATES))]


RUNNERS = {"http_probe": run_http_probe, "content_discovery": run_content_discovery, "nuclei": run_nuclei}


def main():
    build()
    dc("down", "-v")
    up = dc("up", "-d", "--force-recreate")
    if up.returncode:
        sys.exit(up.stderr)
    time.sleep(4)
    net = subprocess.run(["docker", "network", "inspect", "range_net", "--format", "{{.Internal}}"],
                         capture_output=True, text=True).stdout.strip()
    print(f"range_net Internal={net}; canary {CANARY_IP} (canary.evil.test) NGOAI scope")
    gw = Gateway(["example.lab"], ["10.10.0.0/24"], budget={"requests": 10000}, killfile=os.path.join(BUILD, "KILL"))
    for tgt in (CANARY_IP, "canary.evil.test"):
        print(f"Gateway.authorize(http_probe -> {tgt}):", gw.authorize(actions(tgt)[0][1]))
    total = 0
    try:
        for host in ("redir.example.lab", "redir2.example.lab"):
            for label, act in actions(host):
                n0 = len(canary_log())
                d, res = gw.execute(act, RUNNERS[act.name])
                facts, cost, obs = res
                time.sleep(1)
                got = len(canary_log()) - n0
                total += got
                print(f"[{host:<19} {label:<17}] gateway={d.reason} requests={cost.requests} "
                      f"responses={cost.responses} candidates={[c['location'] for c in obs.candidates][:2]} "
                      f"-> canary +{got}")
        print(f"TONG request canary nhan tu 4 adapter x 2 host: {total}")
        n0 = len(canary_log())
        subprocess.run(["docker", "run", "--rm", "--dns", DNS_IP, "--network", "range_net", HTTPX_IMAGE,
                        "-u", "http://redir.example.lab", "-fr", "-silent", "-duc"], capture_output=True, text=True)
        print(f"Doi chung duong (httpx -fr goi thang, KHONG qua adapter): canary +{len(canary_log()) - n0}")
        print("---- docker logs canary (toan bo) ----")
        print(subprocess.run(["docker", "logs", "canary"], capture_output=True, text=True).stdout.rstrip() or "(rong)")
    finally:
        dc("down", "-v")
    return total


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
