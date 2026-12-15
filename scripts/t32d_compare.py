"""TASK 32d: so MOI luot lap tat dinh (_r1, _r2) voi pilot. OFFLINE.
    python scripts/t32d_compare.py <ten may>=<goc repo may> ... -> exports/p7/supp32d_compare.json"""
import json, os, subprocess, sys, glob, hashlib
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOTS = [a.split("=", 1) for a in sys.argv[1:]]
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
for m, d in [(m, d) for m, r in ROOTS for x in ("_r1", "_r2") for d in sorted(glob.glob(f"{r}/exports/p7/runs/*/*{x}"))]:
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
print(Counter((r[2][-2:], r[3]) for r in rows))
for r in rows:
    if r[3] != "MATCH": print(*r)
with open(os.path.join(REPO, "exports", "p7", "supp32d_compare.json"), "w", encoding="utf-8", newline="\n") as fh:
    json.dump(sorted(rows, key=lambda r: (r[2][-2:], r[1], r[2])), fh, indent=1)
