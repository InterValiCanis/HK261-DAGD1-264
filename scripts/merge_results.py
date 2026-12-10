"""Gop ket qua nhieu may (nhanh results/<may>-<ngay> hoac thu muc da tai ve) cho mot vong.

    python scripts/merge_results.py --plan queues/round1/plan.json results/may-nha-20261212 results/azure-20261212 ...
        [--from-dirs] [--out exports/p4/merged/round1]

Moi doi so la ten nhanh git (doc bang `git archive`) hoac, voi --from-dirs, thu muc chua results/<may>/.
Kiem (that bai -> ma 1, KHONG gop):
  - moi may: cung commit (meta + run_manifest tung bien the) va cung commit ghi trong plan;
  - cung library_config_sha256 tren MOI run cua MOI may (hash cau hinh: thu tu action, wordlist, allowlist...);
  - moi bien the chi tren MOT may (trung -> bao), dung may da xep trong plan;
  - bien the co trong plan ma khong may nao nop -> bao THIEU; bien the la (khong trong plan) -> bao.
Dat -> chep variants/<v>/ vao --out/<v>/ + merge.json (nguon tung bien the) + merge.md.
"""
import io, json, os, shutil, subprocess, sys, tarfile, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.lib import storage as ST  # noqa: E402


def load_branch(branch, dest, repo=ROOT):
    """git archive <branch> -> giai nen vao dest."""
    data = subprocess.run(["git", "-C", repo, "archive", "--format=tar", branch], capture_output=True,
                          check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        tf.extractall(dest, filter="data")
    return dest


def machines_in(root):
    base = os.path.join(root, "results")
    return {m: os.path.join(base, m) for m in sorted(os.listdir(base))} if os.path.isdir(base) else {}


def check(sources, plan):
    """sources: [(nhan nguon, may, thu muc results/<may>)] -> bao cao {ok, problems, assignment, ...}."""
    problems, owner, cfg = [], {}, {}
    want = plan["assignment"]
    for label, m, d in sources:
        meta = json.load(open(os.path.join(d, "meta.json"), encoding="utf-8"))
        if meta["commit"] != plan["commit"]:
            problems.append(f"{label}: commit {meta['commit'][:12]} != plan {plan['commit'][:12]}")
        if meta.get("round") != plan.get("round"):
            problems.append(f"{label}: vong {meta.get('round')} != {plan.get('round')}")
        if meta.get("partial"):
            problems.append(f"{label}: ket qua do dang (partial)")
        for v in meta["variants"]:
            r = meta["runs"].get(v) or {}
            if r.get("commit") and r["commit"] != plan["commit"]:
                problems.append(f"{label}/{v}: run_manifest commit {r['commit'][:12]} != plan")
            cfg.setdefault(r.get("library_config_sha256"), []).append(f"{m}/{v}")
            if v in owner:
                problems.append(f"TRUNG: {v} tren {owner[v][0]} va {m}")
                continue
            owner[v] = (m, os.path.join(d, "variants", v))
            if v not in want:
                problems.append(f"LA: {v} (may {m}) khong co trong plan")
            elif want[v] != m:
                problems.append(f"SAI MAY: {v} tren {m}, plan xep {want[v]}")
    if len(cfg) > 1 or None in cfg:
        problems.append("hash cau hinh khac nhau: " + json.dumps({str(k)[:12]: v for k, v in cfg.items()}))
    missing = sorted(set(want) - set(owner))
    problems += [f"THIEU: {v} (plan xep {want[v]})" for v in missing]
    return {"ok": not problems, "problems": problems, "missing": missing,
            "owner": {v: o[0] for v, o in sorted(owner.items())}, "dirs": {v: o[1] for v, o in owner.items()},
            "library_config_sha256": sorted(k for k in cfg if k)}


def merge(rep, out):
    os.makedirs(out, exist_ok=True)
    for v, d in sorted(rep["dirs"].items()):
        shutil.copytree(d, os.path.join(out, v), dirs_exist_ok=True)
    body = {k: rep[k] for k in ("ok", "problems", "missing", "owner", "library_config_sha256")}
    ST.write_json_atomic(os.path.join(out, "merge.json"), body)
    md = ["# Gop ket qua nhieu may", "", f"dat: {rep['ok']}", "", "| bien the | may |", "|---|---|"]
    md += [f"| {v} | {m} |" for v, m in rep["owner"].items()]
    md += ["", "## Van de", ""] + [f"- {p}" for p in rep["problems"] or ["(khong)"]]
    ST.write_text_atomic(os.path.join(out, "merge.md"), "\n".join(md) + "\n")


def main(argv):
    opt = lambda n, d=None: argv[argv.index(n) + 1] if n in argv else d  # noqa: E731
    plan = json.load(open(opt("--plan"), encoding="utf-8"))
    skip = {opt("--plan"), opt("--out")}
    refs = [a for a in argv[1:] if not a.startswith("--") and a not in skip]
    tmp = tempfile.mkdtemp(prefix="merge_")
    sources = []
    try:
        for i, ref in enumerate(refs):
            root = ref if "--from-dirs" in argv else load_branch(ref, os.path.join(tmp, str(i)))
            sources += [(ref, m, d) for m, d in machines_in(root).items()]
        rep = check(sources, plan)
        out = opt("--out", os.path.join(ROOT, "exports", "p4", "merged", plan["round"]))
        if rep["ok"]:
            merge(rep, out)
        print(json.dumps({k: rep[k] for k in ("ok", "problems", "owner")}, ensure_ascii=False, indent=1))
        return 0 if rep["ok"] else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
