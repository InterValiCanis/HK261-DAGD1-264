from reconf.schema import FactType, make_fact, Observation, CostVector

def run_test(action, findings) -> tuple:
    """findings" list (ftype, raw_value). Trả về dict: (list_facts, cost)"""

    obs = Observation(action_id=action.id, source="test:" + action.adapter, raw_ref="mem://fixture", raw_hash="fixturehash")

    facts = []
    for ftype, raw in findings:
        facts.append(make_fact(ftype, raw, provenance=[obs.id]))
    cost = CostVector(requests=len(findings), alerts={})
    return facts, cost