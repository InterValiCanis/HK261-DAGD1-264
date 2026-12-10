"""Liet ke file .php trong docroot cua image app PHP dung digest (docker create + docker cp, KHONG chay container) va
phan nhom theo ma nguon (range/gen/v2/gt/privileged_php.py). Chi bao cao: CHUA giao voi phat hien cua thu vien.

    python scripts/gt_php_enum.py   -> exports/p4/diag/php_enum.{json,md}
"""
import json
import os
import random
import subprocess
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

from v2 import generate as gen  # noqa: E402
from v2.gt import privileged_php as PP  # noqa: E402

OUT = os.path.join(ROOT, "exports", "p4", "diag", "php_enum")


def image_tar(image, path):
    cid = subprocess.run(["docker", "create", image], capture_output=True, text=True, check=True).stdout.strip()
    try:
        return subprocess.run(["docker", "cp", f"{cid}:{path}", "-"], capture_output=True, check=True).stdout
    finally:
        subprocess.run(["docker", "rm", cid], capture_output=True)


def main():
    cat = gen.catalog()["apps"]
    rep = {"rules": PP.__doc__, "apps": {}}
    for app in PP.PHP_APPS:
        img = cat[app]["image"]
        src = PP.DOCROOT[app][1]
        files, static = PP.enumerate_tar(app, image_tar(img, src), src)
        g = Counter(x[1] for x in files)
        why = Counter(f"{x[1]}:{x[2].split(':')[0]}" for x in files)
        rng = random.Random(f"php_enum|{app}")            # vi du tat dinh
        ex = {k: [x[0] for x in rng.sample([y for y in files if y[1] == k], min(10, g[k]))] for k in "abc"}
        rep["apps"][app] = {"image": img, "image_docroot": src, "served_docroot": PP.DOCROOT[app][0],
                            "php": len(files), "groups": dict(g), "reasons": dict(why), "static_files": static,
                            "examples": ex, "files": files}
    with open(OUT + ".json", "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rep, fh, indent=1)
    md = ["# Liet ke file .php trong docroot (nguon dac quyen, theo ma nguon)", "",
          "Script `scripts/gt_php_enum.py`, quy tac `range/gen/v2/gt/privileged_php.py`. Chua giao voi phat hien cua "
          "thu vien, chua tinh tran/recall.", "", "| app | .php | (a) entry | (b) include | (c) khong xac dinh | file tinh |",
          "|---|---|---|---|---|---|"]
    for a, r in rep["apps"].items():
        md.append(f"| {a} | {r['php']} | {r['groups'].get('a', 0)} | {r['groups'].get('b', 0)} | "
                  f"{r['groups'].get('c', 0)} | {r['static_files']} |")
    for a, r in rep["apps"].items():
        md += ["", f"## {a}", "", "Ly do: " + ", ".join(f"`{k}` {n}" for k, n in sorted(r["reasons"].items()))]
        for k in "abc":
            md.append(f"- ({k}): " + ", ".join(f"`{p}`" for p in r["examples"][k]))
    with open(OUT + ".md", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(md) + "\n")
    write_catalog(rep)
    return rep


CATALOG_OUT = os.path.join(ROOT, "range", "catalog", "gt", "privileged_php.yaml")


def write_catalog(rep):
    """Nguon GT dac quyen (commit cung repo): chi nhom (a) cua moi app, gan voi digest image. Bo sinh GT doc file nay
    (routes.load_privileged_entries) va tu choi khi digest trong catalog.yaml khac digest o day."""
    lines = ["# SINH TU DONG boi scripts/gt_php_enum.py - KHONG sua tay. Quy tac: range/gen/v2/gt/privileged_php.py",
             "# Nguon liet ke co dac quyen (cay file docroot cua image dung digest), nhom (a) = diem vao. Nhom (b), (c)",
             "# va file tinh la trung tinh (khong vao GT). Doc lap voi phat hien cua thu vien attacker.",
             "apps:"]
    for app in sorted(rep["apps"]):
        r = rep["apps"][app]
        lines += [f"  {app}:", f"    image: \"{r['image']}\"", f"    image_docroot: \"{r['image_docroot']}\"",
                  "    entries:"]
        for path, g, why in sorted(r["files"]):
            if g == "a":
                lines.append(f"      - {{path: \"{path}\", why: \"{why}\"}}")
    tmp = CATALOG_OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(tmp, CATALOG_OUT)


if __name__ == "__main__":
    for a, r in main()["apps"].items():
        print(a, r["php"], r["groups"], r["reasons"], "static", r["static_files"])
