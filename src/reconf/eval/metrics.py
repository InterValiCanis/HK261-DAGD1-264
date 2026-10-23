def prf1(found_index: dict, truth_index: dict) -> dict:
    found = set(found_index.keys())
    truth = set(truth_index.keys())

    tp = len(found & truth)
    fp = len(found - truth)
    fn = len(truth - found)

    p = tp / (tp + fp) # precision
    r = tp / (tp + fn) # recall
    f1 = 2 * p * r / (p + r)

    return {"tp": tp, "fp": fp, "fn": fn,  "precision": p, "recall": r, "f1": f1}

