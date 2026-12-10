"""Sinh exports/machine_profile.json cho MAY NAY (Windows va Linux; dung chung bootstrap_vm.sh).

    python scripts/machine_profile.py [--pytest RC] [--canary RC] [--out <file>]

Noi dung = vm_prereq.profile(): hostenv.profile (may, OS, RAM, CPU, thu muc du lieu, dia trong) + commit, docker info,
image ghim thieu/khop (image tu build so ID ghim), library_config_sha256, ready. RECON_MACHINE_ID dat ten may.
calibrate.py va export_results.py dong goi file nay vao nhanh results/* neu co. Ma thoat 0 = ready, 1 = chua san sang
(file VAN duoc ghi de xem ly do).
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]

import vm_prereq as VP  # noqa: E402
from reconf.lib.storage import write_json_atomic  # noqa: E402

DEFAULT_OUT = VP.PROFILE


def main(argv, run=VP.sh):
    if any(a in ("-h", "--help") for a in argv[1:]):
        print(__doc__)
        return 0
    opt = lambda n: argv[argv.index(n) + 1] if n in argv else None  # noqa: E731
    rc = lambda v: None if v is None else int(v)  # noqa: E731
    out = opt("--out") or DEFAULT_OUT
    p = VP.profile(rc(opt("--pytest")), rc(opt("--canary")), run=run)
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    write_json_atomic(out, p)
    print(json.dumps({k: p.get(k) for k in ("machine_id", "commit", "ready", "images_missing", "local_images")},
                     ensure_ascii=False))
    return 0 if p["ready"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
