import subprocess, os, sys
sys.path.insert(0, os.path.join("..", "..", "src"))
from reconf.telemetry import collect_waf_alerts
out = subprocess.run(["docker", "compose", "logs", "www"],
                     cwd="build", capture_output=True, text=True).stdout
print("footprint WAF (www):", collect_waf_alerts(out.splitlines()))