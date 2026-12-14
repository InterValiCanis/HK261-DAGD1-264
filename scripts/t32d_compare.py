import json, os, subprocess, sys, glob, hashlib
S = sys.argv[1]; REPO = sys.argv[2]
BR = ["origin/results/may-nha-pilot-20261212", "origin/results/azure-pilot-20261212"]
def gshow(path):
    for b in BR:
        r = subprocess.run(["git", "-C", REPO, "show", f"{b}:{path}"], capture_output=True)
        if r.returncode == 0: return r.stdout.decode("utf-8"), b
    return None, None
def norm_facts(txt):
    d = json.loads(txt)
    def strip(x):
        if isinstance(x, dict): return {k: strip(v) for k, v in x.items() if k not in ("t", "ts", "time", "first_seen", "last_seen", "wall", "elapsed_s")}
        if isinstance(x, list): return [strip(v) for v in x]
        return x
    return hashlib.sha256(json.dumps(strip(d), sort_keys=True).encode()).hexdigest()
def seq(txt):
    out = []
    for l in txt.splitlines():
        if not l.strip(): continue
        r = json.loads(l)
        out.append((r.get("action") or r.get("name"), r.get("cost"), r.get("event") or r.get("kind")))
    return out
KEYS = ["order", "spent", "n_invocations", "recall_main", "recall_relaxed", "C_lib_actual", "stop", "cuts"]
rows = []
for d in sorted(glob.glob(f"{S}/*/exports/p7/runs/*/*_r2")):
    m = d.split(os.sep)[0].replace("\\", "/").split("/")[-1] if False else d.replace("\\", "/").split("/")[-6]
    v, pol = d.replace("\\", "/").split("/")[-2:]
    base = pol[:-3]
    pr_new = json.load(open(f"{d}/policy_result.json", encoding="utf-8"))
    txt, br = gshow(f"exports/p7/runs/{v}/{base}/policy_result.json")
    if txt is None:
        rows.append((m, v, pol, "NO_PILOT", "")); continue
    pr_old = json.loads(txt)
    diffs = [k for k in KEYS if pr_old.get(k) != pr_new.get(k)]
    fo, _ = gshow(f"exports/p7/runs/{v}/{base}/attacker_facts.json")
    fn = open(f"{d}/attacker_facts.json", encoding="utf-8").read()
    if norm_facts(fo) != norm_facts(fn): diffs.append("attacker_facts")
    lo, _ = gshow(f"exports/p7/runs/{v}/{base}/policy_log.jsonl")
    ln = open(f"{d}/policy_log.jsonl", encoding="utf-8").read()
    if seq(lo) != seq(ln): diffs.append("policy_log_seq")
    rows.append((m, v, pol, "MATCH" if not diffs else "DIFF", ",".join(diffs) + f" [{br.split('/')[-1]}]"))
from collections import Counter
print(Counter(r[3] for r in rows))
for r in rows:
    if r[3] != "MATCH": print(*r)
json.dump(rows, open(f"{S}/cmp32d.json", "w"), indent=1)
