"""TASK 32g (bổ sung sau pilot, SV duyệt 14/12 08:49): SBOM cho mọi image ghim digest + mã repo, bằng syft trong container
ghim digest (không cài công cụ lên máy). Không mạng (--network none; syft đọc image qua docker socket), tắt kiểm cập nhật.

    python scripts/kpi_sbom.py [--repro exports/kpi/repro.json] [--out exports/kpi/sbom] [--only <chuỗi con>]

Ra: <out>/<tên>.spdx.json.gz (SPDX 2.3, gzip mtime=0) cho từng image + repo; <out>/index.{json,md}: image@digest, số gói,
sha256 tệp. SPDX của syft chứa documentNamespace ngẫu nhiên + thời điểm tạo -> tệp không tất định bit-cho-bit; tập gói thì
tất định với cùng image + cùng syft (index ghi sha256 của danh sách gói đã sắp xếp: packages_sha256).
"""
import argparse
import gzip
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SYFT = "anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"   # syft 1.57.2
SYFT_VERSION = "1.57.2"
REPO_DIRS = {"src", "scripts", "range", "baselines"}        # quét mã repo: chỉ các thư mục mã đã commit


def safe(ref):
    name, _, dg = ref.partition("@sha256:")
    return name.replace("/", "_").replace(":", "_") + "_" + dg[:12]


def syft(src, extra=(), args=()):
    argv = ["docker", "run", "--rm", "--network", "none", "-e", "SYFT_CHECK_FOR_APP_UPDATE=false",
            "-v", "//var/run/docker.sock:/var/run/docker.sock", *extra, SYFT, src, *args, "-o", "spdx-json", "-q"]
    env = {**os.environ, "MSYS_NO_PATHCONV": "1"}
    r = subprocess.run(argv, capture_output=True, env=env)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.decode("utf-8", "replace")[-2000:])
    return r.stdout


def pkg_digest(doc):
    rows = sorted(f"{p.get('name')}@{p.get('versionInfo')}" for p in doc.get("packages", []))
    return len(rows), hashlib.sha256("\n".join(rows).encode()).hexdigest()


def write_gz(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as g:
        g.write(data)
    os.replace(tmp, path)
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repro", default=os.path.join(HERE, "exports", "kpi", "repro.json"))
    ap.add_argument("--out", default=os.path.join(HERE, "exports", "kpi", "sbom"))
    ap.add_argument("--only", default=None)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    with open(a.repro, encoding="utf-8") as f:
        images = json.load(f)["images"]
    targets = [(k, f"docker:{k}", v["role"], (), ()) for k, v in sorted(images.items())]
    # mã repo (requirements, go/python manifest...): mount chỉ đọc
    # mã repo: chỉ tệp phụ thuộc đã commit (requirements*.txt ở gốc + range/gen); loại thư mục dữ liệu/build/công cụ
    excl = []
    for d in sorted(os.listdir(HERE)):
        if os.path.isdir(os.path.join(HERE, d)) and d not in REPO_DIRS:
            excl += ["--exclude", f"./{d}/**"]
    excl += ["--exclude", "./range/gen/build/**", "--exclude", "./**/__pycache__/**"]
    targets.append(("repo:range-v2", "dir:/src", "mã repo (requirements đã commit)", ("-v", f"{HERE}:/src:ro"), excl))
    idx_path = os.path.join(a.out, "index.json")
    idx = {}
    if os.path.exists(idx_path):
        with open(idx_path, encoding="utf-8") as f:
            idx = json.load(f).get("items", {})
    for ref, src, role, extra, args in targets:
        if a.only and a.only not in ref:
            continue
        t0 = time.time()
        try:
            out = syft(src, extra, args)
        except RuntimeError as ex:
            idx[ref] = {"role": role, "status": "lỗi", "error": str(ex)[-500:]}
            print(f"LỖI {ref}: {str(ex)[-200:]}", flush=True)
            continue
        doc = json.loads(out)
        n, ph = pkg_digest(doc)
        fn = ("repo_range-v2" if ref.startswith("repo:") else safe(ref)) + ".spdx.json.gz"
        sh = write_gz(os.path.join(a.out, fn), out)
        idx[ref] = {"role": role, "status": "ok", "file": fn, "sha256": sh, "packages": n, "packages_sha256": ph,
                    "seconds": round(time.time() - t0, 1)}
        print(f"ok {ref} {n} gói {time.time() - t0:.0f}s", flush=True)
    res = {"tool": {"image": SYFT, "version": SYFT_VERSION, "format": "SPDX 2.3 JSON (gzip)"},
           "items": dict(sorted(idx.items()))}
    tmp = idx_path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    os.replace(tmp, idx_path)
    L = ["# SBOM (TASK 32g, bổ sung sau pilot)", "",
         f"Công cụ: `{SYFT}` (syft {SYFT_VERSION}), chạy `--network none`, đọc image qua docker socket, tắt kiểm cập nhật. "
         "Định dạng SPDX 2.3 JSON nén gzip. Tệp SPDX không tất định bit-cho-bit (namespace ngẫu nhiên + thời điểm); "
         "`packages_sha256` = sha256 danh sách `tên@phiên bản` đã sắp xếp, tất định với cùng image + cùng syft.", "",
         "| image / nguồn | vai trò | số gói | tệp | packages_sha256 |", "|---|---|---|---|---|"]
    for ref, v in res["items"].items():
        if v["status"] == "ok":
            L.append(f"| `{ref}` | {v['role']} | {v['packages']} | {v['file']} | `{v['packages_sha256'][:16]}` |")
        else:
            L.append(f"| `{ref}` | {v['role']} | lỗi | — | {v['error'][:80]} |")
    L += ["", "Lệnh: `python scripts/kpi_sbom.py` (đọc danh sách image từ exports/kpi/repro.json)."]
    with open(os.path.join(a.out, "index.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L) + "\n")
    bad = [k for k, v in res["items"].items() if v["status"] != "ok"]
    print(f"xong: {len(res['items']) - len(bad)} ok, {len(bad)} lỗi")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
