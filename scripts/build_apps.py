"""Build cac app trong catalog khong co image chinh thuc dung duoc: clone ma nguon tai ref da ghim, kiem SHA, docker build.
Moi lan tai (git/maven/go module) dien ra o muc Docker host luc BUILD, khong phai tu mang lab."""
import os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "range", "gen", "build", "_src")
APPS = {
    "minio": {"repo": "https://github.com/minio/minio", "ref": "RELEASE.2025-10-15T17-29-55Z",
              "sha": "9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a", "tag": "range/minio:RELEASE.2025-10-15T17-29-55Z"},
    "petclinic": {"repo": "https://github.com/spring-projects/spring-petclinic", "ref": None, "dir": "spring-petclinic",
                  "sha": "1a87d2987d2cb7bd4247859db286b068cad1c40c", "tag": "range/petclinic:1a87d29"},
    "caddy-ratelimit": {"tag": "range/caddy-ratelimit:2-5625512"},
}

def sh(*a, **kw):
    print("+", " ".join(a), flush=True)
    return subprocess.run(a, check=True, **kw)

def ensure_src(name, a):
    d = os.path.join(SRC, a.get("dir", name))
    if not os.path.isdir(d):
        os.makedirs(SRC, exist_ok=True)
        if a["ref"]:
            sh("git", "clone", "-q", "--depth", "1", "--branch", a["ref"], a["repo"], d)
        else:
            sh("git", "clone", "-q", a["repo"], d)
            sh("git", "-C", d, "checkout", "-q", a["sha"])
    head = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    if head != a["sha"]:
        sys.exit(f"{name}: HEAD {head} != SHA ghim {a['sha']}")
    return d

def build(name):
    a = APPS[name]
    df = os.path.join(ROOT, "range", "apps", name, "Dockerfile")
    ctx = ensure_src(name, a) if "sha" in a else os.path.dirname(df)
    sh("docker", "build", "-q", "-f", df, "-t", a["tag"], ctx)
    return a["tag"]

if __name__ == "__main__":
    for n in (sys.argv[1:] or list(APPS)):
        print(n, "->", build(n))
