import sys, os
import json

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))

from reconf.schema import FactType, make_fact, upsert, canon_service
from loader import load_spec

def generate_facts(spec: dict) -> dict:
    index = {}
    for domain in spec["domains"]:
        dname = domain["name"]
        for sd in domain["subdomains"]:
            fqdn = f"{sd['name']}.{dname}"
            upsert(index, make_fact(FactType.DOMAIN_DNS, fqdn, provenance=["gt:spec"]))
            ip = sd["ip"]
            upsert(index, make_fact(FactType.IP, ip, provenance=["gt:spec"]))
            for svc in sd.get("services", []):
                service = canon_service(ip, svc["port"], svc["proto"])
                upsert(index, make_fact(FactType.SERVICE, service, attributes={"tech": svc["tech"], "port": svc["port"]}, provenance=["gt:spec"]))
                upsert(index, make_fact(FactType.TECHNOLOGY, svc["tech"], provenance=["gt:spec"]))
                for path in svc.get("endpoints", []):
                    url = f'{svc["proto"]}://{fqdn}{path}'
                    upsert(index, make_fact(FactType.ENDPOINT, url, provenance=["gt:spec"]))
            for exp in sd.get("exposures", []):
                upsert(index, make_fact(FactType.EXPOSURE, exp["type"], attributes={"path": exp.get("path")}, provenance=["gt:spec"]))
    return index

def fact_to_dict(f) -> dict:
    return {
        "id": f.id,
        "type": f.type.value,
        "value": f.value,
        "attributes": f.attributes,
        "confidence": f.confidence,
        "state": f.state.value,
        "provenance": f.provenance,
        "first_seen": f.first_seen.isoformat(),
        "last_seen": f.last_seen.isoformat(),
    }

def dump_ground_truth(index: dict, path: str):
    facts = [fact_to_dict(index[k]) for k in sorted(index.keys())]
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"topology": "t01", "facts": facts}, fh,
                  indent=2, ensure_ascii=False, sort_keys=True)

def test_oracle_counts():
    from collections import Counter
    spec = load_spec(os.path.join(HERE, "..", "spec", "t01.yaml"))
    idx = generate_facts(spec)
    got = Counter(k[0] for k in idx)
    expect = {"domain_dns": 2, "ip": 2, "service": 2, "technology": 2, "endpoint": 4, "exposure": 1}
    assert len(idx) == 13, f"tong phai 13, got {len(idx)}"
    assert dict(got) == expect, f"phan ra sai: {dict(got)}"
    print("PASS: 13 facts", dict(got))


if __name__ == "__main__":
    import sys
    from collections import Counter
    name = sys.argv[1] if len(sys.argv) > 1 else "t01.yaml"
    topo = os.path.splitext(name)[0]
    spec = load_spec(os.path.join(HERE, "..", "spec", name))
    idx = generate_facts(spec)
    out = os.path.join(HERE, "build", topo, "ground_truth.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    dump_ground_truth(idx, out)
    print(topo, "GT total", len(idx), dict(Counter(k[0] for k in idx)))