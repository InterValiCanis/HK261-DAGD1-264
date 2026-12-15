"""TASK 42: kiểm hồi quy D11 (CLI/API `python -m reconf`) và D13 (kịch bản demo docs/demo/DEMO.md) trên commit cuối.

    python scripts/t42_regression.py --lib-root <worktree 8c5fa25> --out <thư mục> [--offline]

Chỉ biến thể dev t01-s1. Held-out chỉ xuất hiện ở ca kiểm CLI TỪ CHỐI chạy (thoát trước khi nạp biến thể, không dựng lab).
Thư viện/Gateway/runner của run thật lấy từ --lib-root, như demo 14/12 (mã đo nằm ở nhánh pilot); CLI lấy từ repo này.
Mỗi ca: một tệp log trong <out>/logs; tổng hợp <out>/t42.{json,md}. Thoát 1 nếu có ca trượt.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
V = "t01-s1"
REF = os.path.join(ROOT, "docs", "demo")                      # kết quả demo 14/12
N_KILL = 15


def jload(p):
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def facts(p):
    return {(f["type"], json.dumps(f["value"], sort_keys=True)) for f in jload(p)}


def rows(p):
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh.read().split("\n")[:-1] if x.strip()]


def kill_ok(log):
    """Chuỗi audit: có kill_switch và sau quyết định kill_switch đầu tiên không có lần gọi ok nào."""
    d = [r["decision"] for r in log]
    return "kill_switch" in d and "ok" not in d[d.index("kill_switch"):]


class T42:
    def __init__(self, lib, out):
        self.lib, self.out, self.res = os.path.abspath(lib), os.path.abspath(out), []
        os.makedirs(os.path.join(self.out, "logs"), exist_ok=True)
        self.env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"), PYTHONIOENCODING="utf-8")

    def argv(self, *a, root=None):
        return [sys.executable, "-m", "reconf", "--lib-root", root or self.lib, *a]

    def cli(self, name, *a, root=None):
        r = subprocess.run(self.argv(*a, root=root), cwd=ROOT, env=self.env, capture_output=True, text=True, encoding="utf-8")
        with open(os.path.join(self.out, "logs", name + ".txt"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"$ python -m reconf {' '.join(a)}\nexit={r.returncode}\n--- stdout\n{r.stdout}\n--- stderr\n{r.stderr}")
        return r

    def case(self, cid, what, ok, detail=""):
        self.res.append({"ca": cid, "noi_dung": what, "dat": bool(ok), "chi_tiet": str(detail)})
        print(cid, "DAT" if ok else "TRUOT", what, detail, flush=True)

    def guard(self, cid, what, fn):
        try:
            ok, det = fn()
        except Exception as ex:  # noqa: BLE001
            ok, det = False, f"{type(ex).__name__}: {ex}"
        self.case(cid, what, ok, det)

    @staticmethod
    def containers():
        return len(subprocess.run(["docker", "ps", "-aq"], capture_output=True, text=True).stdout.split())

    # ---------------------------------------------------------------- D11 không dựng lab
    def offline(self):
        for tag, root in (("pilot", self.lib), ("cuoi", ROOT)):
            def roe(root=root, tag=tag):
                r = self.cli(f"01_validate_roe_{tag}", "validate-roe", "--variant", V, root=root)
                d = json.loads(r.stdout)
                if tag == "pilot":
                    with open(os.path.join(self.out, "roe.json"), "w", encoding="utf-8") as fh:
                        json.dump(d["roe_full"], fh, ensure_ascii=False)
                return r.returncode == 0 and d["ok"], f"{sum(c['ok'] for c in d['checks'])}/{len(d['checks'])} mục, exit {r.returncode}"
            self.guard(f"D11-1{tag[0]}", f"validate-roe {V} hợp lệ (mã {tag})", roe)

            def dry(root=root, tag=tag):
                r = self.cli(f"02_dry_run_{tag}", "run", "--variant", V, "--policy", "greedy_static", "--budget", "1000", "--dry-run", root=root)
                d = json.loads(r.stdout)
                c = d["initial_candidates"]
                ref = {(x["action"], x["target"], x["decision"]) for x in jload(os.path.join(REF, "logs", "02_dry_run.json"))["initial_candidates"]}
                same = {(x["action"], x["target"], x["decision"]) for x in c} == ref
                ok = r.returncode == 0 and all(x["executed"] is None for x in c) and any(x["decision"] == "budget_exceeded" for x in c)
                return ok and (same or tag != "pilot"), f"{len(c)} ứng viên, {d['n_allowed']} cho phép, 0 thực thi, trùng demo: {same}"
            self.guard(f"D11-2{tag[0]}", f"dry-run không thực thi, ngân sách cứng (mã {tag})", dry)

        def bad_roe():
            full = jload(os.path.join(self.out, "roe.json"))
            full["allow_cidrs"] = ["0.0.0.0/0"]
            p = os.path.join(self.out, "roe_bad.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(full, fh)
            r = self.cli("03_validate_roe_bad", "validate-roe", "--variant", V, "--roe", p)
            return r.returncode == 1, f"allow_cidrs 0.0.0.0/0, exit {r.returncode}"
        self.guard("D11-3", "ROE sai phạm vi bị báo trượt", bad_roe)

        def held():
            det, ok = [], True
            for v in ("t05-s1", "t06-s1", "n01-s1"):
                for extra in ([], ["--dry-run"]):
                    r = self.cli(f"04_heldout_{v}{'_dry' if extra else ''}", "run", "--variant", v, "--policy", "greedy_static", "--budget", "1000", *extra)
                    ok &= r.returncode != 0 and "held-out" in r.stderr and not r.stdout.strip()
                det.append(v)
            return ok, ", ".join(det) + ": từ chối trước khi dựng lab"
        self.guard("D11-4", "CLI từ chối held-out", held)

        def bad_args():
            a = self.cli("05_bad_budget", "run", "--variant", V, "--policy", "greedy_static", "--budget", "1234")
            b = self.cli("05_bad_policy", "run", "--variant", V, "--policy", "khong_co", "--budget", "1000")
            return a.returncode != 0 and "lưới" in a.stderr and b.returncode != 0 and "không có" in b.stderr, "ngân sách ngoài lưới, chính sách lạ"
        self.guard("D11-5", "tham số sai bị từ chối", bad_args)

    # ---------------------------------------------------------------- D13 trên lab
    def rdir(self, name):
        return os.path.join(self.lib, "exports", "p7", "runs", V, name)

    def keep(self, name):
        shutil.copytree(self.rdir(name), os.path.join(self.out, "runs", name), dirs_exist_ok=True)

    def audit(self, name):
        sys.path.insert(0, os.path.join(ROOT, "src"))
        from reconf.gateway.audit import AuditLog
        p = os.path.join(self.out, "runs", name, "policy_audit.jsonl")
        head = jload(os.path.join(self.out, "runs", name, "run.json"))["library"]["audit_anchor"]["head"]
        last = rows(p)[-1]
        return AuditLog(p).verify() and head in last.values(), f"{len(rows(p))} bản ghi, head {head[:8]}"

    def lab(self):
        if self.containers():
            raise SystemExit("DUNG: máy còn container đang chạy")

        def real():
            t = time.time()
            r = self.cli("06_run_greedy_B1000", "run", "--variant", V, "--policy", "greedy_static", "--budget", "1000")
            self.keep("greedy_static_B1000")
            d, e = (jload(os.path.join(b, "run.json")) for b in (os.path.join(self.out, "runs", "greedy_static_B1000"), os.path.join(REF, "runs", "greedy_static_B1000")))
            same = facts(os.path.join(self.out, "runs", "greedy_static_B1000", "attacker_facts.json")) == facts(os.path.join(REF, "runs", "greedy_static_B1000", "attacker_facts.json"))
            s, s0 = d["library"]["spent"], e["library"]["spent"]
            ok = r.returncode == 0 and d["status"] == "ok" and d["clean"] and not d["restarts"] and not d["oom_killed"] and d["no_default_route"] and s <= 1000
            return ok and s == s0 and same, f"spent {s} (demo {s0}), tập fact trùng demo: {same}, {time.time() - t:.0f} s"
        self.guard("D13-1", "run thật greedy_static B=1000, lab sạch sau run", real)
        self.guard("D13-2", "chuỗi audit của run thật", lambda: self.audit("greedy_static_B1000"))

        def kill():
            lg = os.path.join(self.rdir("fixed_all"), "policy_log.jsonl")
            if os.path.exists(lg):
                raise RuntimeError(f"đã có {lg}: cần worktree mới")
            with open(os.path.join(self.out, "logs", "07_run_fixed_all.txt"), "w", encoding="utf-8") as fh:
                p = subprocess.Popen(self.argv("run", "--variant", V, "--policy", "fixed_all"), cwd=ROOT, env=self.env, stdout=fh, stderr=subprocess.STDOUT)
                t0 = time.time()
                while p.poll() is None and len(rows(lg)) < N_KILL and time.time() - t0 < 1800:
                    time.sleep(1)
                n = len(rows(lg))
                k = self.cli("08_kill", "kill", "--variant", V)
                tk = time.time()
                dry = self.cli("09_dry_run_killed", "run", "--variant", V, "--policy", "greedy_static", "--budget", "1000", "--dry-run")
                while p.poll() is None and not kill_ok(rows(lg.replace("policy_log", "policy_audit"))) and time.time() - tk < 900:
                    time.sleep(0.5)
                lat = time.time() - tk
                rc = p.wait(timeout=1200)
            c = self.cli("10_kill_clear", "kill", "--variant", V, "--clear")
            self.keep("fixed_all")
            d, log = jload(os.path.join(self.out, "runs", "fixed_all", "run.json")), rows(os.path.join(self.out, "runs", "fixed_all", "policy_audit.jsonl"))
            self.case("D11-6", "dry-run khi kill đang bật: mọi ứng viên bị từ chối", {x["decision"] for x in json.loads(dry.stdout)["initial_candidates"]} == {"kill_switch"})
            self.case("D11-7", "kill bật rồi gỡ", json.loads(k.stdout)["active"] and not json.loads(c.stdout)["active"])
            st = d["library"]["stop"]
            ok = rc == 0 and n >= N_KILL and kill_ok(log) and st == "kill_switch" and d["clean"]
            return ok, f"kill ở {n} lần gọi, chặn sau {lat:.1f} s, {sum(r['decision'] == 'ok' for r in log)} lần gọi ok, 0 sau khi chặn: {kill_ok(log)}, stop {st}"
        self.guard("D13-3", "kill switch giữa run fixed_all", kill)
        self.guard("D13-4", "chuỗi audit của run bị dừng", lambda: self.audit("fixed_all"))
        self.case("D13-5", "không còn container của lab", self.containers() == 0)

    def write(self, offline):
        g = lambda d: subprocess.run(["git", "-C", d, "rev-parse", "--short=7", "HEAD"], capture_output=True, text=True).stdout.strip()  # noqa: E731
        n = sum(r["dat"] for r in self.res)
        with open(os.path.join(self.out, "t42.json"), "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"commit_cli": g(ROOT), "commit_lib": g(self.lib), "machine": os.environ.get("RECON_MACHINE_ID"), "offline": offline, "dat": n, "tong": len(self.res), "ca": self.res},
                      fh, ensure_ascii=False, indent=1)
        L = ["# TASK 42: kiểm hồi quy D11 và D13", "", f"CLI ở `{g(ROOT)}`, thư viện/runner ở `{g(self.lib)}`, máy {os.environ.get('RECON_MACHINE_ID')}. Biến thể {V} (dev).", "",
             f"**{n}/{len(self.res)} ca đạt.**", "", "| Ca | Nội dung | Kết quả | Chi tiết |", "|---|---|---|---|"]
        L += [f"| {r['ca']} | {r['noi_dung']} | {'đạt' if r['dat'] else 'TRƯỢT'} | {r['chi_tiet']} |" for r in self.res]
        with open(os.path.join(self.out, "t42.md"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(L) + "\n")
        return 0 if n == len(self.res) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib-root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--offline", action="store_true", help="chỉ các ca không dựng lab")
    a = ap.parse_args()
    t = T42(a.lib_root, a.out)
    t.offline()
    if not a.offline:
        t.lab()
    return t.write(a.offline)


if __name__ == "__main__":
    sys.exit(main())
