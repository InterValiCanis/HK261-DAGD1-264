"""Lưu trữ NGOÀI git các thư mục build/<v>@<tag> (log IDS thô Suricata/Zeek, oracle, gt, ...) — QĐ SV 14/12 ~12:10 điểm 3.

    python scripts/archive_build_logs.py --build D:/wt_round2_prep/build --out D:/lab-cache/archive \
        --name pilot_builds_may-nha_20261214 [--manifest exports/archive_manifest_pilot.json]
    python scripts/archive_build_logs.py --verify <archive.tar.zst> --manifest exports/archive_manifest_pilot.json

- Băm sha256 MỌI tệp của mọi thư mục có '@' trong tên (trước khi nén).
- suricata/rules/all.rules: cùng một bộ luật ghim lặp ở mọi run -> lưu MỘT bản `rulesets/<sha256>.rules`; manifest ghi
  sha256 từng bản (khôi phục y hệt).
- tar (đường dẫn <tag>/<tệp>) nén zstd cửa sổ dài; ghi atomic (.part -> đổi tên).
- Kiểm: giải nén luồng, băm lại từng tệp, đối chiếu manifest (đủ tệp, đúng hash, đúng cỡ). KHÔNG xoá gì.
"""
import argparse
import hashlib
import io
import json
import os
import sys
import tarfile
import time

import zstandard

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src")]
from reconf.lib import storage as ST  # noqa: E402

RULES_REL = "suricata/rules/all.rules"


def sha256_file(p, bs=1 << 20):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(bs), b""):
            h.update(b)
    return h.hexdigest()


def scan(build):
    dirs = {}
    for tag in sorted(d for d in os.listdir(build) if "@" in d and os.path.isdir(os.path.join(build, d))):
        files = {}
        base = os.path.join(build, tag)
        for r, _, fs in os.walk(base):
            for f in fs:
                p = os.path.join(r, f)
                rel = os.path.relpath(p, base).replace(os.sep, "/")
                files[rel] = [sha256_file(p), os.path.getsize(p)]
        dirs[tag] = files
    return dirs


def build_archive(build, dirs, out_path):
    rules = {}
    cctx = zstandard.ZstdCompressor(
                                    compression_params=zstandard.ZstdCompressionParameters.from_level(
                                        12, window_log=27, enable_ldm=True, threads=-1))
    part = out_path + ".part"
    with open(part, "wb") as fh, cctx.stream_writer(fh) as zw, tarfile.open(fileobj=zw, mode="w|") as tar:
        for tag, files in dirs.items():
            for rel in sorted(files):
                p = os.path.join(build, tag, *rel.split("/"))
                if rel == RULES_REL:
                    rules.setdefault(files[rel][0], p)
                    continue
                tar.add(p, arcname=f"{tag}/{rel}", recursive=False)
        for sha, p in sorted(rules.items()):
            tar.add(p, arcname=f"rulesets/{sha}.rules", recursive=False)
    os.replace(part, out_path)
    return sorted(rules)


def verify(archive, man):
    """-> (ok, chi tiết). Mọi tệp manifest phải có trong lưu trữ với đúng sha256 + cỡ (all.rules qua rulesets/)."""
    got, extra = {}, []
    dctx = zstandard.ZstdDecompressor(max_window_size=1 << 31)
    with open(archive, "rb") as fh, dctx.stream_reader(fh) as zr, tarfile.open(fileobj=zr, mode="r|") as tar:
        for m in tar:
            if not m.isfile():
                continue
            h, n, f = hashlib.sha256(), 0, tar.extractfile(m)
            for b in iter(lambda: f.read(1 << 20), b""):
                h.update(b)
                n += len(b)
            got[m.name] = [h.hexdigest(), n]
    bad, missing = [], []
    for tag, files in man["dirs"].items():
        for rel, (sha, size) in files.items():
            key = f"rulesets/{sha}.rules" if rel == RULES_REL else f"{tag}/{rel}"
            if key not in got:
                missing.append(key)
            elif got[key] != [sha, size]:
                bad.append(key)
    expected = {f"{t}/{r}" for t, fs in man["dirs"].items() for r in fs if r != RULES_REL} | \
               {f"rulesets/{s}.rules" for s in man["rulesets"]}
    extra = sorted(set(got) - expected)
    return not (bad or missing or extra), {"files_in_archive": len(got), "bad_hash": bad[:20], "missing": missing[:20],
                                           "extra": extra[:20]}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--build")
    ap.add_argument("--out")
    ap.add_argument("--name")
    ap.add_argument("--verify")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "exports", "archive_manifest_pilot.json"))
    a = ap.parse_args(argv)
    if a.verify:
        man = json.load(open(a.manifest, encoding="utf-8"))
        ok, det = verify(a.verify, man)
        print(json.dumps({"ok": ok, "archive_sha256": sha256_file(a.verify), "manifest_archive_sha256":
                          man["archive"]["sha256"], **det}, ensure_ascii=False))
        return 0 if ok and sha256_file(a.verify) == man["archive"]["sha256"] else 1
    t0 = time.time()
    dirs = scan(a.build)
    os.makedirs(a.out, exist_ok=True)
    arch = os.path.join(a.out, a.name + ".tar.zst")
    rulesets = build_archive(a.build, dirs, arch)
    man = {"note": "Lưu trữ NGOÀI git build/<v>@<tag> (QĐ SV 14/12 ~12:10 điểm 3). all.rules lưu một bản/sha256.",
           "source_dir": a.build.replace("\\", "/"), "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "archive": {"file": os.path.basename(arch), "locations": [arch.replace("\\", "/")],
                       "sha256": sha256_file(arch), "bytes": os.path.getsize(arch)},
           "rulesets": rulesets, "n_dirs": len(dirs), "n_files": sum(len(f) for f in dirs.values()),
           "bytes_original": sum(s for f in dirs.values() for _, s in f.values()), "dirs": dirs}
    ok, det = verify(arch, man)
    man["verify"] = {"ok": ok, "at": time.strftime("%Y-%m-%dT%H:%M:%S"), **det}
    ST.write_json_atomic(a.manifest, man)
    print(json.dumps({"ok": ok, "archive": arch, "bytes": man["archive"]["bytes"], "bytes_original":
                      man["bytes_original"], "n_dirs": len(dirs), "n_files": man["n_files"],
                      "wall_s": round(time.time() - t0, 1), **det}, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
