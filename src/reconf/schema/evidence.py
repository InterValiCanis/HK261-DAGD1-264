from .core import FactType, EvidenceState, Fact, _now
from .canonical import canon_domain, canon_ip, canon_technology, canon_url, canon_service

_CANON = {
    FactType.DOMAIN_DNS: canon_domain,
    FactType.IP: canon_ip,
    FactType.TECHNOLOGY: canon_technology,
    FactType.ENDPOINT: canon_url,
}

def make_fact(ftype, raw_value, attributes=None, provenance=None, state=EvidenceState.OBSERVED, confidence=1.0):
    canon = _CANON.get(ftype, lambda x: x.strip())
    value = canon(raw_value)
    return Fact(type=ftype, value=value,
                attributes=attributes or {},
                provenance=provenance or [],
                state=state, confidence=confidence)

_STRENGTH = {EvidenceState.OBSERVED: 3, EvidenceState.INFERRED: 2, EvidenceState.STALE: 1}

def upsert(index: dict, fact: Fact) -> Fact:
    old = index.get(fact.key)
    if old is None:
        index[fact.key] = fact
        return fact

    for p in fact.provenance:
        if p not in old.provenance:
            old.provenance.append(p)
    old.last_seen = _now()
    old.confidence = 1 - (1 - old.confidence)*(1 - fact.confidence)
    if old.state != EvidenceState.CONFLICTING and _STRENGTH.get(fact.state, 0) > _STRENGTH.get(old.state, 0):
        old.state = fact.state
    for k, v in fact.attributes.items():
        if k in old.attributes and old.attributes[k] != v:
            old.state = EvidenceState.CONFLICTING
        else:
            old.attributes[k] = v
    return old

def lineage_ratio(facts) -> float:
    facts = list(facts)
    if not facts:                      
        return 0.0
    s = sum(1 for f in facts if f.provenance)   
    return s / len(facts)

                

    
