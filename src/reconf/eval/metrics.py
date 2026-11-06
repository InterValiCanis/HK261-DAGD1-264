def prf1(found_index: dict, truth_index: dict) -> dict:
    found = set(found_index.keys())
    truth = set(truth_index.keys())

    tp = len(found & truth)
    fp = len(found - truth)
    fn = len(truth - found)

    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0

    return {"tp": tp, "fp": fp, "fn": fn,  "precision": p, "recall": r, "f1": f1}

_FACT_TYPES = ["domain_dns","ip","service","technology","endpoint","exposure"]

def prf1_by_type(found_index: dict, truth_index: dict) -> dict:
    out = {}
    for t in _FACT_TYPES:
        f = {k:v for k,v in found_index.items() if k[0]==t}
        g = {k:v for k,v in truth_index.items() if k[0]==t}
        if f or g:
            out[t] = prf1(f, g)
    out["overall"] = prf1(found_index, truth_index)
    return out

