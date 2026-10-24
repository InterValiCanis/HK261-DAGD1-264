import os
import yaml

from loader import load_spec

HERE = os.path.dirname(__file__)

_IMAGE = {"nginx": "nginx:1.27-alpine", "apache": "httpd:2.4-alpine"}

def build_compose(spec: dict) -> dict:
    network = spec["network"]
    services = {}
    for domain in spec["domains"]:
        for sd in domain["subdomains"]:
            name = sd["name"]
            tech = sd["services"][0]["tech"]
            services[name] = {
                "image": _IMAGE.get(tech, "nginx:1.27-alpine"),
                "container_name": name,
                "expose": ["80"],
                "networks": {"range_net": {"ipv4_address": sd["ip"]}},
            }
    return {
        "services": services,
        "networks": {
            "range_net": {
                "driver": "bridge",
                "ipam": {"config": [{"subnet": network}]},
            }
        },
    }

def dump_compose(spec: dict, path: str):
    with open(path, "w", encoding="utf-8") as fh:
        yaml.safe_dump(build_compose(spec), fh, sort_keys=False, default_flow_style=False)

if __name__ == "__main__":
    spec = load_spec(os.path.join(HERE, "..", "spec", "t01.yaml"))
    out = os.path.join(HERE, "docker-compose.yml")
    dump_compose(spec, out)
    print("Da sinh:", out)