"""Chia viec theo BIEN THE (template, seed) cho nhieu may: moi chinh sach cua mot bien the chay tren CUNG mot may
(so sanh chinh sach tren cung bien the khong bi lech do may). Sinh 1 hang doi YAML / may cho scripts/run_queue.py.

    python scripts/shard_jobs.py round1 [--policies lib] [--commit HEAD] [--out queues/round1]
    -> queues/round1/<may>.yaml + queues/round1/plan.json

Ban chia vong 1 (co dinh): may-nha = t01 s1-2, t03 s1-2; azure = t04 s1-2; oracle = t02 s1-2.
Held-out t05/t06 KHONG BAO GIO duoc xep (kiem cung).
"""
import json, os, subprocess, sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts"), os.path.join(ROOT, "range", "gen")]
from reconf.lib import storage as ST  # noqa: E402

HELD_OUT = {"t05", "t06", "n01"}
PLANS = {
    "round1": {"may-nha": [("t01", 1), ("t01", 2), ("t03", 1), ("t03", 2)],
               "azure": [("t04", 1), ("t04", 2)],
               "oracle": [("t02", 1), ("t02", 2)]},
    # pilot P7 (de xuat, can bang theo uoc luong gio may tu vong 1: scripts/p7_estimate.py): 3/3/2 bien the
    "pilot": {"may-nha": [("t01", 1), ("t01", 2), ("t03", 1)],
              "azure": [("t04", 1), ("t04", 2), ("t03", 2)],
              "oracle": [("t02", 1), ("t02", 2)]},
    # pilot P7 chi 2 may (SV 13/12: may nha + Azure; Oracle mat ket noi): moi may 1 bien the t03 (AIMD, cham) + 1 t04 (lon)
    "pilot2": {"may-nha": [("t01", 1), ("t02", 2), ("t03", 2), ("t04", 1)],
               "azure": [("t01", 2), ("t02", 1), ("t03", 1), ("t04", 2)]},
    # do vong 2 (TASK 24, cuoi cung): can theo uoc luong gio (exports/gt_v3/r2_bound_v3_task25.md: nha 4,9 h / Oracle
    # 6,9 h theo de xuat -> chuyen t03-s1 sang may nha: ~6,2 h / ~5,6 h); Azure de yen cho EV6
    "round2": {"may-nha": [("t04", 1), ("t01", 1), ("t03", 2), ("t01", 2), ("t03", 1)],
               "oracle": [("t04", 2), ("t02", 1), ("t02", 2)]},
}
# chinh sach -> tham so p4_run (moi job = 1 tien trinh `python scripts/p4_run.py <mode> t:s [...]`)
# do tran vong 1 = CUNG che do vong 0 (--mode ceiling: tat Suricata, nhu exports/p4 vong 0)
POLICIES = {"lib": ["lib", "--mode", "ceiling"], "gt": ["gt", "--mode", "ceiling"]}


def variant(t, s):
    return f"{t}-s{s}"


def validate(plan):
    """Moi bien the dung 1 may, khong held-out. -> plan (raise ValueError neu sai)."""
    seen = {}
    for m, vs in plan.items():
        for t, s in vs:
            if t in HELD_OUT:
                raise ValueError(f"{variant(t, s)}: held-out, khong duoc xep")
            if (t, s) in seen:
                raise ValueError(f"{variant(t, s)} xep tren 2 may: {seen[(t, s)]}, {m}")
            seen[(t, s)] = m
    return plan


def p7_jobs(t, s):
    """Pilot: 4 chinh sach tien to x 1 (B_MAX, cat sau) + 8 chinh sach fill x |B_GRID| -> 36 job / bien the."""
    from p7_policy_tables import B_GRID
    from reconf.lib import policies as PO
    v = variant(t, s)
    out = [{"id": f"{v}/{p}", "variant": v, "policy": p, "argv": ["scripts/p7_run.py", p, f"{t}:{s}"]}
           for p in PO.PREFIX_POLICIES]
    out += [{"id": f"{v}/{p}_B{b}", "variant": v, "policy": p, "B": b,
             "argv": ["scripts/p7_run.py", p, f"{t}:{s}", "--B", str(b)]} for p in PO.PER_B_POLICIES for b in B_GRID]
    return out


def jobs_for(t, s, policies):
    out = []
    for p in policies:
        if p == "p7":
            out += p7_jobs(t, s)
            continue
        if p not in POLICIES:
            raise ValueError(f"chinh sach la: {p}")
        out.append({"id": f"{variant(t, s)}/{p}", "variant": variant(t, s), "policy": p,
                    "argv": ["scripts/p4_run.py", *POLICIES[p], f"{t}:{s}"]})
    return out


def shard(plan, policies, commit, round_name):
    validate(plan)
    queues = {}
    for m, vs in plan.items():
        queues[m] = {"round": round_name, "machine": m, "commit": commit, "policies": list(policies),
                     "jobs": [j for t, s in vs for j in jobs_for(t, s, policies)]}
    return queues


def resolve_commit(ref, root=ROOT):
    """Ref bat ky (HEAD, ten nhanh, sha ngan) -> sha DAY DU (git rev-parse --verify <ref>^{commit}); run_queue so sanh
    sha day du, nen hang doi KHONG BAO GIO chua ten ref. Sha 40 ky tu hex: giu nguyen."""
    if len(ref) == 40 and all(c in "0123456789abcdef" for c in ref.lower()):
        return ref.lower()                         # sha day du (co the chua fetch tren may nay)
    r = subprocess.run(["git", "-C", root, "rev-parse", "--verify", f"{ref}^{{commit}}"], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"--commit {ref}: khong phai commit ({r.stderr.strip()})")
    return r.stdout.strip()


def main(argv):
    name = argv[1] if len(argv) > 1 and not argv[1].startswith("--") else "round1"
    opt = lambda n, d: argv[argv.index(n) + 1] if n in argv else d  # noqa: E731
    policies = opt("--policies", "lib").split(",")
    commit = resolve_commit(opt("--commit", "HEAD"))
    out = opt("--out", os.path.join(ROOT, "queues", name))
    qs = shard(PLANS[name], policies, commit, name)
    os.makedirs(out, exist_ok=True)
    for m, q in qs.items():
        with open(os.path.join(out, f"{m}.yaml"), "w", encoding="utf-8", newline="\n") as fh:
            yaml.safe_dump(q, fh, sort_keys=False, allow_unicode=True)
    ST.write_json_atomic(os.path.join(out, "plan.json"),
                         {"round": name, "commit": commit, "policies": policies,
                          "assignment": {variant(t, s): m for m, vs in PLANS[name].items() for t, s in vs}})
    for m, q in qs.items():
        print(m, [j["id"] for j in q["jobs"]])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
