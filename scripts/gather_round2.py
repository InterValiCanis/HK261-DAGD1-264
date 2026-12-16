"""Gom dữ liệu 8 run vòng 2 (dev) từ hai nhánh kết quả đã đẩy, cho `python -m reconf report round2 -- --src <out>`.

    git fetch origin results/azure-round2-20261212 results/may-nha-round2-20261212
    python scripts/gather_round2.py --out <thư mục>

Kết quả: <out>/<biến thể>/export/... + machine.txt. Không cần lab, không sửa cây làm việc. Vị trí đã đối chiếu hash với bộ gốc dùng cho báo cáo.
"""
import argparse
import io
import os
import subprocess
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REF = {"azure": "origin/results/azure-round2-20261212", "may-nha": "origin/results/may-nha-round2-20261212"}
SRC = {"t01-s1": ("may-nha", "exports/p4/t01-s1"), "t01-s2": ("azure", "exports/p4/t01-s2"), "t02-s1": ("azure", "exports/p4/t02-s1"),
       "t02-s2": ("azure", "exports/p4/t02-s2"), "t03-s1": ("azure", "exports/p4/t03-s1"), "t03-s2": ("may-nha", "exports/p4/t03-s2"),
       "t04-s1": ("may-nha", "exports/p4/reruns/t04-s1_20261212T032230"), "t04-s2": ("may-nha", "exports/p4/t04-s2")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    for v, (m, path) in SRC.items():
        r = subprocess.run(["git", "-C", ROOT, "archive", REF[m], path], capture_output=True)
        if r.returncode:
            raise SystemExit(f"{v}: {r.stderr.decode(errors='replace').strip()}\nChạy git fetch như hướng dẫn ở đầu tệp.")
        d = os.path.join(a.out, v, "export")
        n = 0
        with tarfile.open(fileobj=io.BytesIO(r.stdout)) as t:
            for x in t:
                if x.isfile():
                    p = os.path.join(d, *os.path.relpath(x.name, path).replace("\\", "/").split("/"))
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "wb") as fh:
                        fh.write(t.extractfile(x).read())
                    n += 1
        with open(os.path.join(a.out, v, "machine.txt"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(m + "\n")
        print(v, m, n, "tệp")
    return 0


if __name__ == "__main__":
    sys.exit(main())
