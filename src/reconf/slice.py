from reconf.schema import CostVector, upsert
from reconf.actions.fake_adapter import run_fake
from reconf.eval.metrics import prf1

def run_slice(truth_index, jobs, gateway, audit) -> dict:
    found = {}
    total_cost = CostVector()
    for action, findings in jobs:
        decision = gateway.authorize(action)
        audit.append({"action_id": action.id, "name": action.name,
                      "target": action.target, "allow": decision.allow, "reason": decision.reason})
        if not decision.allow:
            continue
        facts, cost = run_fake(action, findings)
        for f in facts:
            upsert(found, f)
        gateway.charge({"requests": cost.requests})
        total_cost = total_cost.merge(cost)
    metrics = prf1(found, truth_index)
    return {"metrics": metrics, "cost": total_cost, "audit_ok": audit.verify()}

if __name__ == "__main__":
    import sys, os
    HERE = os.path.dirname(__file__)
    sys.path.insert(0, os.path.join(HERE, ".."))
    sys.path.insert(0, os.path.join(HERE, "..", "..", "range", "gen"))
    from reconf.schema import FactType, Action
    from reconf.gateway.gateway import Gateway
    from reconf.gateway.audit import AuditLog
    from groundtruth import generate_facts
    from loader import load_spec

    truth = generate_facts(load_spec(os.path.join(HERE, "..", "..", "range", "spec", "t01.yaml")))
    audit_path = os.path.join(HERE, "slice_audit.jsonl")
    if os.path.exists(audit_path):
        os.remove(audit_path)

    gw = Gateway(allow_domains=["example.lab"], allow_cidrs=["10.10.0.0/24"],
                 budget={"requests": 100}, killfile="KILL")
    audit = AuditLog(audit_path)

    a1 = Action(name="passive_dns", adapter="fake", target="www.example.lab", params={"max_requests": 3})
    f1 = [(FactType.DOMAIN_DNS, "www.example.lab"),
          (FactType.IP, "10.10.0.11"),
          (FactType.TECHNOLOGY, "nginx")]
    a2 = Action(name="passive_dns", adapter="fake", target="evil.com", params={"max_requests": 1})
    f2 = [(FactType.DOMAIN_DNS, "evil.com")]

    out = run_slice(truth, [(a1, f1), (a2, f2)], gw, audit)
    print("metrics    :", out["metrics"])
    print("cost req   :", out["cost"].requests)
    print("audit_ok   :", out["audit_ok"])
    print("so dong log:", sum(1 for _ in open(audit_path)))