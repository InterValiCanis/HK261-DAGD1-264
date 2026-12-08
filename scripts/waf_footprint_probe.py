"""Tien ich tay (can range dang chay): in footprint WAF cua container www trong build/<topo>.
Chay: python scripts/waf_footprint_probe.py t01. KHONG phai test (truoc day chay docker ngay khi import)."""
import os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
from reconf.telemetry import collect_waf_alerts

def main(topo="t01", container="www"):
    build = os.path.join(HERE, "..", "range", "gen", "build", topo)
    out = subprocess.run(["docker", "compose", "logs", container], cwd=build, capture_output=True, text=True).stdout
    print(f"footprint WAF ({container}):", collect_waf_alerts(out.splitlines()))

if __name__ == "__main__":
    main(*sys.argv[1:3])
