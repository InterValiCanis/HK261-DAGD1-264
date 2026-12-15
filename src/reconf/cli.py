"""Prototype CLI (D11, D13) — lớp MỎNG gọi lại code hiện có, KHÔNG đổi logic thư viện/Gateway/bộ chấm.

    PYTHONPATH=src python -m reconf validate-roe --variant t01-s1
    PYTHONPATH=src python -m reconf run --variant t01-s1 --policy greedy_static --budget 1000 [--dry-run]
    PYTHONPATH=src python -m reconf score --run-dir exports/p7/runs/t01-s1/greedy_static_B1000 [--gt-v3 <thư mục>]
    PYTHONPATH=src python -m reconf kill --variant t01-s1 [--clear]
    PYTHONPATH=src python -m reconf report {round2,ustar,lineage,safety,repro,legacy} [-- <tham số của script>]

--lib-root <worktree>: mã thư viện/Gateway/runner nạp từ <lib-root>/src và lệnh run gọi <lib-root>/scripts/p7_run.py
(mặc định: repo chứa CLI). Dùng khi thư viện của đợt đo nằm ở worktree khác (vd round2-prep @ commit pilot).

- validate-roe : resolve manifest biến thể -> ROE; kiểm (i) allow_cidrs/allow_domains hợp lệ, (ii) mọi host mục tiêu
                 trong ROE, (iii) IP loại trừ (gateway bridge) ngoài phạm vi Gateway, (iv) nguồn thụ động khai báo,
                 (v) held-out bị từ chối. Thoát 1 nếu có kiểm tra trượt.
- run          : gọi scripts/p7_run.py <policy> tXX:N [--B b] (lab cô lập, Gateway, audit, run_manifest như pilot).
  --dry-run    : KHÔNG dựng lab, KHÔNG gửi gói: dựng Gateway với ROE + ngân sách, cho Gateway quyết định (execute
                 dry_run=True) mọi ứng viên (action, mục tiêu) khả dụng ở trạng thái đầu, in quyết định + c_max và lệnh
                 run thật sẽ chạy. Kill switch: tạo file KILL trong thư mục build của biến thể -> Gateway từ chối mọi
                 action ("kill_switch"); dry-run báo nếu file đang tồn tại.
- score        : chấm attacker_facts.json của một run theo GT v3 (gt_v3_final + routing + neutral, như 21d) bằng bộ
                 chấm chung score.recall (Q1).
- report       : chạy script báo cáo có sẵn (p4_round2_summary, p7_ustar, kpi_lineage, kpi_safety, kpi_repro,
                 kpi_legacy_crosswalk) với tham số truyền qua.
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # repo chứa CLI
HELD_OUT = {"t05", "t06", "n01"}
REPORTS = {"round2": "p4_round2_summary.py", "ustar": "p7_ustar.py", "lineage": "kpi_lineage.py",
           "safety": "kpi_safety.py", "repro": "kpi_repro.py", "legacy": "kpi_legacy_crosswalk.py"}


def _use_root(root):
    """Nạp reconf.* / v2.* từ <root> (đặt TRƯỚC khi import module con)."""
    import reconf
    src = os.path.join(root, "src", "reconf")
    if os.path.abspath(src) not in [os.path.abspath(p) for p in reconf.__path__]:
        reconf.__path__.insert(0, src)
    for p in (os.path.join(root, "range", "gen"), os.path.join(root, "scripts")):
        if p not in sys.path:
            sys.path.insert(0, p)


def _gateway(L, Gateway, m, budget, killfile):
    """Gateway như runner (ROE, IP loại trừ nếu thư viện có, ngân sách, kill switch, trần tốc độ)."""
    import inspect
    roe = m["roe"]
    kw = dict(budget={"requests": budget}, killfile=killfile, passive_sources=roe["passive_sources"],
              rate_limit=L.RATE_LIMIT)
    if "deny_ips" in inspect.signature(Gateway.__init__).parameters:
        kw["deny_ips"] = _deny(L, m)
    return Gateway(roe["allow_domains"], roe["allow_cidrs"], **kw)


def _deny(L, m):
    return list(L.deny_ips_of(m)) if hasattr(L, "deny_ips_of") else []


def _build_dirs(root, v):
    """Thư mục build của các lượt chạy biến thể v (build/<v>@<chế độ>-<thời điểm>), mới nhất trước."""
    b = os.path.join(root, "build")
    if not os.path.isdir(b):
        return []
    ds = [os.path.join(b, d) for d in os.listdir(b) if d == v or d.startswith(v + "@")]
    return sorted(ds, key=os.path.getmtime, reverse=True)


def _roe_module():
    """gateway/roe.py của repo chứa CLI: --lib-root có thể trỏ về commit cũ chưa có tệp này (TASK 32f)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("reconf_cli_roe", os.path.join(HERE, "src", "reconf", "gateway", "roe.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _variant(s):
    tid, seed = s.split("-s") if "-s" in s else s.split(":")
    return tid, int(seed)


def _refuse_heldout(tid):
    if tid in HELD_OUT:
        raise SystemExit(f"từ chối: {tid} là held-out (quy tắc 3) — không chạy trinh sát")


def cmd_validate_roe(a):
    _use_root(a.lib_root)
    import ipaddress
    from v2 import generate as gen
    from reconf.lib import library as L
    from reconf.gateway.gateway import Gateway
    tid, seed = _variant(a.variant)
    checks = []
    if tid in HELD_OUT:
        checks.append(("held-out bị từ chối", True, f"{tid} held-out: CLI không cho run"))
    m = gen.resolve(tid, seed)
    roe = m["roe"]
    try:
        nets = [ipaddress.ip_network(c) for c in roe["allow_cidrs"]]
        checks.append(("allow_cidrs hợp lệ", bool(nets), ", ".join(roe["allow_cidrs"])))
    except ValueError as ex:
        checks.append(("allow_cidrs hợp lệ", False, str(ex)))
    checks.append(("allow_domains khác rỗng", bool(roe["allow_domains"]), ", ".join(roe["allow_domains"])))
    deny = _deny(L, m)
    gw = _gateway(L, Gateway, m, 1, os.path.join(a.lib_root, "build", "__no_kill__"))
    tgt = ipaddress.ip_network(m["network"]["target_cidr"])
    front = [h["ip"] for h in m["hosts"] if ipaddress.ip_address(h["ip"]) in tgt]
    checks.append(("host mục tiêu trong ROE", all(gw.in_scope(ip) for ip in front), f"{len(front)} host /24 mục tiêu"))
    checks.append(("domain trong ROE", gw.in_scope(m["domain"]), m["domain"]))
    checks.append(("IP loại trừ ngoài phạm vi Gateway", all(not gw.in_scope(ip) for ip in deny), ", ".join(deny)))
    checks.append(("nguồn thụ động khai báo", bool(roe["passive_sources"]), ", ".join(roe["passive_sources"])))
    checks.append(("ngoài ROE bị từ chối (8.8.8.8, example.com)",
                   not gw.in_scope("8.8.8.8") and not gw.in_scope("example.com"), "deny-by-default"))
    checks.append(("trần tốc độ ROE", L.RATE_LIMIT == 40, f"R = {L.RATE_LIMIT} req/s"))
    # TASK 32f: ROE đầy đủ (owner, cửa sổ thời gian, allowed_actions/protocols, budget theo chiều, concurrency, stop)
    import time
    R = _roe_module()
    if a.roe:
        with open(a.roe, encoding="utf-8") as f:
            full = json.load(f)
    else:
        full = R.default_roe(m, L, a.budget or 10000, time.time())
    checks += R.validate(full, known_actions=set(L.ORDER))
    scope_same = all(full.get(k) == roe[k] for k in ("allow_domains", "allow_cidrs"))
    checks.append(("ROE đầy đủ cùng phạm vi manifest", scope_same, "allow_domains/allow_cidrs"))
    ok = all(c[1] for c in checks)
    print(json.dumps({"variant": a.variant, "roe": roe, "roe_full": full, "deny_ips": deny,
                      "checks": [{"check": c[0], "ok": c[1], "detail": c[2]} for c in checks], "ok": ok},
                     ensure_ascii=False, indent=1))
    return 0 if ok else 1


def _run_argv(a, tid, seed):
    argv = [sys.executable, os.path.join(a.lib_root, "scripts", "p7_run.py"), a.policy, f"{tid}:{seed}"]
    if a.budget is not None:
        argv += ["--B", str(a.budget)]
    return argv


def cmd_run(a):
    tid, seed = _variant(a.variant)
    _refuse_heldout(tid)
    _use_root(a.lib_root)
    from reconf.lib import library as L, policies as P
    from p7_policy_tables import B_GRID
    if a.policy not in P.REGISTRY:
        raise SystemExit(f"chính sách không có: {a.policy} (có: {', '.join(sorted(P.REGISTRY))})")
    kind = P.REGISTRY[a.policy][1]
    if kind == "fill" and a.budget not in B_GRID:
        raise SystemExit(f"chính sách fill cần --budget thuộc lưới {B_GRID}")
    if kind == "prefix" and a.budget is not None and a.budget not in B_GRID:
        raise SystemExit(f"--budget phải thuộc lưới {B_GRID} (tiền tố chạy B_max rồi cắt)")
    argv = _run_argv(a, tid, seed) if kind == "fill" else _run_argv(argparse.Namespace(**{**vars(a), "budget": None}),
                                                                      tid, seed)
    if not a.dry_run:
        print("chạy:", " ".join(argv[1:]), flush=True)
        return subprocess.call(argv, cwd=a.lib_root)
    from v2 import generate as gen
    from reconf.gateway.gateway import Gateway
    from reconf.schema import Action
    from reconf.lib.runner import scope_target
    m = gen.resolve(tid, seed)
    roe = m["roe"]
    B = a.budget if a.budget is not None else max(B_GRID)
    bd = _build_dirs(a.lib_root, f"{tid}-s{seed}")
    kill = os.path.join(bd[0], "KILL") if bd else os.path.join(a.lib_root, "build", f"{tid}-s{seed}@<lượt>", "KILL")
    gw = _gateway(L, Gateway, m, B, kill)
    try:
        st = L.State(m["domain"], m["dns"]["ip"], roe["allow_cidrs"], _deny(L, m))
    except TypeError:
        st = L.State(m["domain"], m["dns"]["ip"], roe["allow_cidrs"])
    rows = []
    for act in L.ORDER:
        for t in L.targets(st, act):
            p = dict(L.params(st, act, t), rate=L.RATE_LIMIT)
            d, res = gw.execute(Action(name=act, adapter="lib", target=scope_target(act, t, m), params=p),
                                runner=lambda _a: (_ for _ in ()).throw(AssertionError("dry-run không thực thi")),
                                dry_run=True)
            rows.append({"action": act, "target": t, "decision": d.reason, "c_max": L.c_max(p), "executed": res})
    out = {"mode": "dry-run (không dựng lab, không gửi gói)", "variant": f"{tid}-s{seed}", "policy": a.policy,
           "policy_kind": kind, "budget": B, "kill_switch_file": kill, "kill_switch_active": os.path.exists(kill),
           "would_run": " ".join(argv[1:]), "initial_candidates": rows,
           "n_allowed": sum(1 for r in rows if r["decision"] == "ok")}
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


def cmd_score(a):
    _use_root(HERE)                                     # GT v3 + bộ chấm chung nằm ở repo chứa CLI
    from v2 import generate as gen
    from reconf.lib import score as SC
    import gt_v3_21d as D21
    man = json.load(open(os.path.join(a.run_dir, "run_manifest.json"), encoding="utf-8"))
    v = man["variant"]
    tid, seed = _variant(v.replace(":", "-s") if ":" in v else v)
    _refuse_heldout(tid)
    m = gen.resolve(tid, seed)
    gt3, _ = D21.load_v3(a.gt_v3, f"{tid}-s{seed}")
    if gen.manifest_hash(m) != gt3["manifest_sha256"]:
        raise SystemExit("manifest biến thể != GT v3")
    g3, neu = D21.scorer_gt(gt3, m)
    facts = json.load(open(os.path.join(a.run_dir, "attacker_facts.json"), encoding="utf-8"))
    if man.get("slot"):
        from reconf.lib.slot import Slot
        sl = Slot(int(man["slot"]))
        facts = [dict(f, value=sl.unmap_ip(f["value"])) for f in facts]
    fd = {(f["type"], f["value"]): {"attrs": f.get("attrs") or {}} for f in facts}
    r, _, _ = SC.recall(g3, fd, neutral=neu)
    print(json.dumps({"run_dir": a.run_dir, "variant": f"{tid}-s{seed}", "gt": "v3", "macro": r["macro"],
                      "micro": r["micro"], "K_eff": r["K_eff"],
                      "per_type": {t: {k: r["per_type"][t][k] for k in ("total", "found", "fp", "precision", "recall")}
                                   for t in SC.TYPES}}, ensure_ascii=False, indent=1))
    return 0


def cmd_kill(a):
    """Kill switch: tạo (hoặc --clear: xoá) file KILL trong thư mục build của lượt MỚI NHẤT của biến thể. Gateway đọc
    file này trước MỌI quyết định -> từ action kế tiếp mọi action bị từ chối "kill_switch", run dừng (prefix) hoặc
    bỏ hết ứng viên (fill). Không gửi gói, không đụng container."""
    tid, seed = _variant(a.variant)
    bd = _build_dirs(a.lib_root, f"{tid}-s{seed}")
    if not bd:
        raise SystemExit(f"không có thư mục build cho {tid}-s{seed} dưới {a.lib_root}/build")
    k = os.path.join(bd[0], "KILL")
    if a.clear:
        if os.path.exists(k):
            os.remove(k)
    else:
        with open(k, "w", encoding="utf-8") as fh:
            fh.write("kill switch (python -m reconf kill)\n")
    print(json.dumps({"kill_file": k, "active": os.path.exists(k)}, ensure_ascii=False))
    return 0


def cmd_report(a):
    argv = [sys.executable, os.path.join(HERE, "scripts", REPORTS[a.kind])] + [x for x in a.args if x != "--"]
    return subprocess.call(argv, cwd=HERE)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m reconf", description="Prototype CLI (lớp mỏng trên code hiện có)")
    ap.add_argument("--lib-root", default=HERE)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("validate-roe")
    p.add_argument("--variant", required=True)
    p.add_argument("--roe", default=None, help="tệp JSON ROE đầy đủ (TASK 32f); mặc định dựng từ manifest + thư viện")
    p.add_argument("--budget", type=int, default=None, help="ngân sách requests của ROE mặc định (mặc định 10000)")
    p = sub.add_parser("run")
    p.add_argument("--variant", required=True)
    p.add_argument("--policy", required=True)
    p.add_argument("--budget", type=int, default=None)
    p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("score")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--gt-v3", default=os.path.join(HERE, "exports", "gt_v3", "may-nha"))
    p = sub.add_parser("kill")
    p.add_argument("--variant", required=True)
    p.add_argument("--clear", action="store_true")
    p = sub.add_parser("report")
    p.add_argument("kind", choices=sorted(REPORTS))
    p.add_argument("args", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    a.lib_root = os.path.abspath(a.lib_root)
    return {"validate-roe": cmd_validate_roe, "run": cmd_run, "score": cmd_score, "kill": cmd_kill,
            "report": cmd_report}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
