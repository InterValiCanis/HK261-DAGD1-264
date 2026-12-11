"""GT v3 §2.1 (S): danh sach route GET tu MA NGUON dung tag ghim (G4) / spec dong goi trong image.

Chay MOT lan o may chu (co ma nguon da tai, range/gen/build/_src), ghi range/catalog/gt/v3_sources.json (commit) ->
may lab KHONG can tai ma nguon. Moi muc: pattern ({x} = tham so), port (ten cong trong manifest), ref (file:dong).
Route co tham so khong nam trong bang G1 (v3_params.yaml) -> trung tinh o buoc dung GT (khong xu ly o day).

    python range/gen/v2/gt/sources.py range/gen/build/_src
"""
import hashlib
import json
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "..", "..", "catalog", "gt", "v3_sources.json")

PINS = {   # G4: nguon dung tag ghim cua image (catalog.yaml); sha256 cua goi tai ve
    "prometheus": {"image_version": "3.16.0", "revision": "e2e28adeee2c5883d000fc82aca6008cfbf7e96d",
                   "archive": "prometheus.tar.gz", "url": "https://codeload.github.com/prometheus/prometheus/tar.gz/"
                   "e2e28adeee2c5883d000fc82aca6008cfbf7e96d"},
    "traefik": {"image_version": "3.8.1", "revision": "v3.8.1", "archive": "traefik.tar.gz",
                "url": "https://codeload.github.com/traefik/traefik/tar.gz/v3.8.1"},
    "minio": {"image_version": "RELEASE.2025-10-15T17-29-55Z", "revision": "9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a",
              "archive": None, "url": "git clone (scripts/build_apps.py, SHA da kiem)"},
    "minio-console": {"module": "github.com/minio/console v1.7.7-0.20250905210349-2017f33b26e1",
                      "go_sum_h1": "h1:jOW1ggtITn8sreTzUjcdYE/ZffxeVmWstXNlBLOE6j4=", "archive": "minio-console.zip",
                      "url": "https://proxy.golang.org/github.com/minio/console/@v/"
                      "v1.7.7-0.20250905210349-2017f33b26e1.zip"},
    # route UI (khong co trong openapi3.json cua image): pkg/api/api.go dung tag v13.0.2 cua image (nhat ky dac ta 21c)
    "grafana": {"image_version": "13.0.2", "revision": "3fcdbc5a6e5c955bd42bd3715dd03cbad2b078c1",
                "archive": "grafana/api.go", "url": "https://raw.githubusercontent.com/grafana/grafana/"
                "3fcdbc5a6e5c955bd42bd3715dd03cbad2b078c1/pkg/api/api.go"},
}


def _lines(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().splitlines()


def _grep(root, rel, rx, prefix="", port=None):
    out = []
    for i, line in enumerate(_lines(os.path.join(root, rel)), 1):
        for mo in re.finditer(rx, line):
            out.append({"pattern": prefix + mo.group(1), "port": port, "ref": f"{rel}:{i}"})
    return out


def _go_string_array(root, rel, var, prefix="", port=None):
    ls = _lines(os.path.join(root, rel))
    start = next(i for i, l in enumerate(ls) if re.match(rf"var {var} = \[\]string{{", l))
    out = []
    for i in range(start + 1, len(ls)):
        if ls[i].strip() == "}":
            break
        for mo in re.finditer(r'"(/[^"]*)"', ls[i]):
            out.append({"pattern": prefix + mo.group(1), "port": port, "ref": f"{rel}:{i + 1} ({var})"})
    return out


def _go_param(p):
    """Go router: ':name' / '{name}' / '{name:regex}' -> {name}; '*x' (bat-tat-ca) -> None."""
    if "*" in p:
        return None
    p = re.sub(r"\{(\w+)(:[^}]*)?\}", r"{\1}", p)
    return re.sub(r":(\w+)", r"{\1}", p)


def prometheus(root):
    r = os.path.join(root, "x", "prometheus")
    items = _grep(r, "web/web.go", r'router\.Get\("(/[^"]*)"')
    # cau hinh trien khai (generate.py): UI moi, che do server (khong agent)
    items += _go_string_array(r, "web/web.go", "newUIReactRouterPaths")
    items += _go_string_array(r, "web/web.go", "newUIReactRouterServerPaths")
    items += _grep(r, "web/api/v1/api.go", r'\br\.Get\("(/[^"]*)"', prefix="/api/v1")   # web/web.go:770 mount /api/v1
    return items


def traefik(root):
    r = os.path.join(root, "x", "traefik")
    items = _grep(r, "pkg/api/handler.go", r'Methods\(http\.MethodGet\)\.Path\("(/[^"]*)"\)')
    items += [{"pattern": "/dashboard/", "port": None, "ref": "pkg/api/dashboard/dashboard.go:77"}]
    return items


def minio(root):
    r = os.path.join(root, "minio")
    hc = "cmd/healthcheck-router.go"
    mr = "cmd/metrics-router.go"
    base = "/minio"            # cmd/generic-handlers.go:144-145 minioReservedBucketPath
    items = [{"pattern": base + "/health" + p, "port": "api", "ref": f"{hc}:{ln}"}
             for p, ln in (("/cluster", 41), ("/cluster/read", 43), ("/live", 47), ("/ready", 51))]
    items += [{"pattern": base + p, "port": "api", "ref": f"{mr}:{ln}"}
              for p, ln in (("/prometheus/metrics", 63), ("/v2/metrics/cluster", 64), ("/v2/metrics/bucket", 65),
                            ("/v2/metrics/node", 66), ("/v2/metrics/resource", 67), ("/metrics/v3", 74))]
    items.append({"pattern": "/", "port": "api", "ref": "cmd/api-router.go (ListBuckets, GET /)"})
    # console (cong console): spec swagger trong module minio/console dung ban go.mod
    cdir = os.path.join(root, "x", "minio-console", "github.com", "minio")
    cdir = os.path.join(cdir, next(d for d in os.listdir(cdir) if d.startswith("console@")))
    sw = yaml.safe_load(open(os.path.join(cdir, "swagger.yml"), encoding="utf-8"))
    ls = _lines(os.path.join(cdir, "swagger.yml"))
    for p, ops in sorted(sw["paths"].items()):
        if "get" in ops:
            ln = next(i for i, l in enumerate(ls, 1) if l.rstrip() == f"  {p}:")
            items.append({"pattern": sw["basePath"] + p, "port": "console", "ref": f"console swagger.yml:{ln}"})
    items.append({"pattern": "/", "port": "console", "ref": "console web-app (SPA goc)"})
    return items


GRAFANA_AUTH_MW = ("reqSignedIn", "reqSignedInNoAnonymous", "reqGrafanaAdmin", "reqOrgAdmin", "reqRoleForAppRoute",
                   "authorize(", "authorizeInOrg(", "middleware.CanAdminPlugins(", "middleware.ProvisioningAuth(")
# nhat ky dac ta A (11/12 ~21:08): middleware xac thuc khai bao o api.go:62-75 (middleware.ReqSignedIn, ...) va
# ac.Middleware / ac.AuthorizeInOrgMiddleware; route co mot trong so nay -> nguoi chua dang nhap = auth_only


def _go_call_args(text, start):
    """text[start] = '(' -> danh sach doi so cap cao nhat (chuoi), vi tri ket thuc."""
    depth, cur, args, i, q = 0, "", [], start, None
    while i < len(text):
        ch = text[i]
        if q:
            cur += ch
            if ch == q and text[i - 1] != "\\":
                q = None
        elif ch in "\"`":
            q = ch
            cur += ch
        elif ch in "([{":
            depth += 1
            if depth > 1:
                cur += ch
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append(cur.strip())
                return [a for a in args if a], i
            cur += ch
        elif ch == "," and depth == 1:
            args.append(cur.strip())
            cur = ""
        else:
            cur += ch
        i += 1
    raise ValueError("unbalanced call")


def grafana(root):
    """r.Get(...) tren RouteRegister goc (r := hs.RouteRegister, api.go:78; khong tien to nhom). Dong thut > 1 tab nam
    trong khoi if (co feature flag) -> danh dau conditional; tier do log app quyet dinh (route khong dang ky -> 404).
    auth: middleware xac thuc gan voi route (GRAFANA_AUTH_MW) -> danh sach (rong = khong co)."""
    text = open(os.path.join(root, "grafana", "api.go"), encoding="utf-8").read()
    items = []
    for mo in re.finditer(r'(?m)^(\t+)r\.Get\("(/[^"]*)"', text):
        args, _ = _go_call_args(text, text.index("(", mo.start()))
        mws = [" ".join(a.split()) for a in args[1:-1]]
        auth = [a.split("(")[0] for a in mws if a.startswith(GRAFANA_AUTH_MW)]
        items.append({"pattern": mo.group(2), "port": None, "ref": f"pkg/api/api.go:{text.count(chr(10), 0, mo.start()) + 1}",
                      "auth": auth, **({"conditional": True} if len(mo.group(1)) > 1 else {})})
    return items


def grafana_openapi(doc, ref="public/openapi3.json"):
    """Spec OpenAPI 3 DONG GOI trong image Grafana -> route GET (server url thuong la /api)."""
    base = ((doc.get("servers") or [{}])[0].get("url") or "").rstrip("/")
    base = re.sub(r"^https?://[^/]+", "", base)
    return [{"pattern": base + p, "port": None, "ref": f"{ref} paths[{p}]"}
            for p, ops in sorted(doc.get("paths", {}).items()) if "get" in ops]


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def build(root):
    out = {"schema": "range-v2/gt3-sources/1", "pins": {}, "apps": {}}
    for k, v in PINS.items():
        out["pins"][k] = dict(v, **({"sha256": _sha(os.path.join(root, v["archive"]))} if v.get("archive") else {}))
    for app, fn in (("prometheus", prometheus), ("traefik", traefik), ("minio", minio), ("grafana", grafana)):
        seen, items = set(), []
        for it in fn(root):
            pat = _go_param(it["pattern"])
            if pat is None or (pat, it["port"]) in seen:
                continue
            seen.add((pat, it["port"]))
            items.append(dict(it, pattern=pat))
        out["apps"][app] = items
    return out


if __name__ == "__main__":
    data = build(sys.argv[1])
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, OUT)
    print({a: len(v) for a, v in data["apps"].items()})
