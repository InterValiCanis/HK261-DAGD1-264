"""Moi thuoc tinh module duoc tham chieu qua bi danh (A.x, Q1.x, L.x, ...) trong script oracle/harness PHAI ton tai.
Goc: lan xac nhan 3 - gt_oracle goi A.nx_suffixes / A.behavior_sig / A.BEHAVIOR_MIN chua tai xuat trong
v2.gt.adjudicate -> AttributeError chi lo ra tren lab (duong vân tay moi chua tung chay offline)."""
import ast, importlib, os, sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
FILES = ["scripts/gt_oracle.py", "scripts/p4_run.py", "scripts/pilot_v2.py", "scripts/component_check.py",
         "scripts/p4_gt_stability.py", "scripts/p4_recompute_offline.py", "scripts/p4_fp_decompose.py",
         "src/reconf/lib/library.py", "src/reconf/lib/runner.py", "scripts/run_queue.py", "scripts/export_results.py",
         "scripts/calibrate.py", "scripts/compare_runs.py", "scripts/merge_results.py",
         "scripts/vm_prereq.py", "scripts/export_canon_images.py"]


def aliases(tree):
    """{bi danh: ten module} tu 'import x as A' / 'from p import m as A' (chi module)."""
    out = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                out[a.asname or a.name.split(".")[0]] = a.name
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            for a in n.names:
                full = f"{n.module}.{a.name}"
                try:
                    importlib.import_module(full)
                except ImportError:
                    continue
                out[a.asname or a.name] = full
    return out


@pytest.mark.parametrize("rel", FILES)
def test_aliased_module_attributes_exist(rel):
    tree = ast.parse(open(os.path.join(ROOT, rel), encoding="utf-8").read())
    al = aliases(tree)
    missing = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in al:
            mod = importlib.import_module(al[n.value.id])
            if not hasattr(mod, n.attr) and not isinstance(n.ctx, ast.Store):
                missing.add(f"{n.value.id}.{n.attr} ({al[n.value.id]})")
    assert not missing, sorted(missing)
