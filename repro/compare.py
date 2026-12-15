"""Cham luot vua chay bang GT v3 va in bang so voi dung o do trong exports/p7/pilot_summary.json. Lech -> exit 1.

Hai nguon lech da biet, khong do ma: xem exports/p4/diag/nondeterministic_sources.md."""
import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PILOT_RUNS = ("b5a176116", "ce65e2e86")   # results/may-nha-pilot-20261212, results/azure-pilot-20261212


def find_run(lib, variant, policy, b):
    for tag in (f"{policy}_B{b}", policy):
        d = os.path.join(lib, "exports", "p7", "runs", variant, tag)
        if os.path.exists(os.path.join(d, "run.json")):
            return tag, d
    raise SystemExit(f"khong thay run {variant}/{policy} trong {lib}")


def last_json(text):
    i = text.index("{")
    return json.JSONDecoder().raw_decode(text[i:])[0]


def table(variant, tag, ref, got):
    """-> (markdown, khop tat ca?)."""
    rows = [("macro GT v3", "macro"), ("micro GT v3", "micro"), ("chi phí (đơn vị)", "spent"), ("số lần gọi", "n_invocations")]
    md, ok = [f"| {variant}/{tag} | pilot | lượt này | khớp |", "|---|---:|---:|---|"], True
    for label, k in rows:
        same = ref[k] == got.get(k)
        ok &= same
        md.append(f"| {label} | {ref[k]} | {got.get(k)} | {'có' if same else 'KHÔNG'} |")
    return "\n".join(md), ok


def pilot_facts(variant, tag):
    """attacker_facts.json cua pilot, doc tu commit ket qua da day len."""
    for c in PILOT_RUNS:
        r = subprocess.run(["git", "-C", ROOT, "show", f"{c}:exports/p7/runs/{variant}/{tag}/attacker_facts.json"], capture_output=True)
        if r.returncode == 0:
            return json.loads(r.stdout.decode("utf-8"))
    raise SystemExit(f"khong doc duoc fact pilot {variant}/{tag}: git fetch origin '+refs/heads/*:refs/remotes/origin/*'")


def facts_diff(ref, got):
    """-> (markdown, cung tap (loai, gia tri)?). Thuoc tinh khac chi bao, khong tinh lech."""
    a, b = ({(f["type"], f["value"]): f.get("attrs") for f in x} for x in (ref, got))
    miss, extra = sorted(set(a) - set(b)), sorted(set(b) - set(a))
    attrs = sorted(k for k in set(a) & set(b) if a[k] != b[k])
    md = [f"Tập fact (loại, giá trị): pilot {len(a)}, lượt này {len(b)}, thiếu {len(miss)}, thừa {len(extra)}; "
          f"cùng giá trị nhưng khác thuộc tính: {len(attrs)}."]
    for name, ks in (("thiếu", miss), ("thừa", extra), ("khác thuộc tính", attrs)):
        md += [f"- {name}: {t} `{v}`" for t, v in ks]
    return "\n".join(md), not miss and not extra


def main():
    ap = argparse.ArgumentParser()
    for x in ("--lib", "--gt-v3", "--variant", "--policy"):
        ap.add_argument(x, required=True)
    ap.add_argument("--budget", type=int, required=True)
    a = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    tag, d = find_run(a.lib, a.variant, a.policy, a.budget)
    r = subprocess.run([sys.executable, "-m", "reconf", "--lib-root", a.lib, "score", "--run-dir", d, "--gt-v3", a.gt_v3],
                       cwd=ROOT, env={**os.environ, "PYTHONPATH": os.path.join(ROOT, "src"), "PYTHONIOENCODING": "utf-8"},
                       capture_output=True, text=True, encoding="utf-8")
    if r.returncode:
        raise SystemExit(r.stdout + r.stderr)
    s = last_json(r.stdout)
    with open(os.path.join(d, "policy_log.jsonl"), encoding="utf-8") as fh:
        log = [json.loads(x) for x in fh if x.strip()]
    run = json.load(open(os.path.join(d, "run.json"), encoding="utf-8"))["library"]
    got = {"macro": s["macro"], "micro": s["micro"], "spent": run["spent"],
           "n_invocations": sum(1 for e in log if e["decision"] == "ok")}
    ref = json.load(open(os.path.join(ROOT, "exports", "p7", "pilot_summary.json"), encoding="utf-8"))["per_run"].get(f"{a.variant}/{tag}")
    if ref is None:
        raise SystemExit(f"pilot khong co o {a.variant}/{tag}")
    md, ok = table(a.variant, tag, ref, got)
    with open(os.path.join(d, "attacker_facts.json"), encoding="utf-8") as fh:
        fmd, fok = facts_diff(pilot_facts(a.variant, tag), json.load(fh))
    recall_ok = all(ref[k] == got[k] for k in ("macro", "micro"))
    md, ok = md + "\n\n" + fmd, ok and fok
    print(md)
    print("\nrecall:", "TRUNG" if recall_ok else "LECH", "| tap fact:", "TRUNG" if fok else "LECH")
    with open(os.path.join(d, "repro_compare.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(md + "\n")
    print("\nKET QUA:", "TRUNG pilot" if ok else "LECH pilot", "| bang:", os.path.join(d, "repro_compare.md"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
