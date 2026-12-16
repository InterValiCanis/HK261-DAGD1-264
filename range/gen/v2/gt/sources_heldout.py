"""GT v3 §2.1 (S, F) cho 3 app CHI co o held-out (petclinic, petstore3, gitea): danh sach route GET tu MA NGUON dung ban ghim
va tu spec / cay tep DONG GOI trong image. Tach khoi sources.py / v3_sources.json de GT cua bien the dev khong doi hash.

Chay MOT lan o may chu -> range/catalog/gt/heldout/v3_sources.json (commit TRUOC khi dung GT held-out):
    python range/gen/v2/gt/sources_heldout.py range/gen/build/_src

Khong request nao toi app; khong doc dau ra cua thu vien hanh dong (nhu sources.py). Muc co tham so ngoai bang
gt/heldout/v3_params.yaml -> trung tinh (G1).
"""
import hashlib
import json
import os
import re
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from v2.gt.go_routes import Walker  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "..", "..", "catalog", "gt", "heldout", "v3_sources.json")

PINS = {
    "petclinic": {"revision": "1a87d2987d2cb7bd4247859db286b068cad1c40c", "dir": "spring-petclinic",
                  "url": "https://github.com/spring-projects/spring-petclinic"},
    "petstore3": {"image": "swaggerapi/petstore3@sha256:7013040e865d642be5ddafd113116710acdb16addb0c4c59d29f0a6d68d2aa93",
                  "dir": "petstore3/image",      # docker cp tu image ghim: /swagger-petstore/{openapi,inflector}.yaml
                  "spec": "openapi.yaml",
                  "spec_sha256_image": "3e9ce213a8fa1fadce1a02313e6458e364af5410609ae5cf4fbf0e64cf2c42ab",
                  "url": "https://github.com/swagger-api/swagger-petstore"},
    "gitea": {"revision": "146cc3eec57174711eac0e0a0c7b38670c6e3922", "tag": "v1.27.3", "dir": "gitea",
              "url": "https://github.com/go-gitea/gitea"},
}
# TASK 43 (16/12, bo sung sau pilot): Gitea DA cai dat -> routers.NormalRoutes() (routers/init.go). (tep, ham Go, tien to mount).
# KHONG lay /api/actions, /api/actions_pipeline (giao thuc runner, tien to khong phai chuoi literal) - khai trong dac ta.
GITEA_FILES = ("routers/web/web.go", "routers/web/githttp.go", "routers/common/lfs.go", "routers/api/v1/api.go",
               "routers/api/packages/api.go", "routers/private/internal.go")
GITEA_MOUNTS = (("routers/web/web.go", "Routes", ""), ("routers/api/v1/api.go", "Routes", "/api/v1"),
                ("routers/private/internal.go", "Routes", "/api/internal"),
                ("routers/api/packages/api.go", "CommonRoutes", "/api/packages"),
                ("routers/api/packages/api.go", "ContainerRoutes", "/v2"))
GITEA_EXTERNAL = {"registerWebRoutes": ("routers/web/web.go", "registerWebRoutes"),
                  "common.AddOwnerRepoGitLFSRoutes": ("routers/common/lfs.go", "AddOwnerRepoGitLFSRoutes"),
                  "addOwnerRepoGitHTTPRouters": ("routers/web/githttp.go", "addOwnerRepoGitHTTPRouters")}
# middleware XAC THUC (luat A, nhu Grafana): web.go registerWebRoutes (verifyAuthWithOptions SignInRequired), api.go reqXxx()
GITEA_AUTH_MW = ("reqSignIn", "adminReq", "reqToken", "reqSelfOrAdmin", "reqBasicOrRevProxyAuth", "reqSiteAdmin")


def _read(path):
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read().replace("\r\n", "\n")


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def petclinic(root):
    """Spring MVC: @GetMapping + tien to @RequestMapping cua lop; actuator theo tai lieu Spring Boot (bat/tat theo env:
    route khong bat -> 404 -> khong phai endpoint, quyet boi log proxy)."""
    base = os.path.join(root, PINS["petclinic"]["dir"])
    src = os.path.join(base, "src", "main", "java")
    files, items = {}, []
    for d, _, fs in sorted(os.walk(src)):
        for f in sorted(fs):
            if not f.endswith(".java"):
                continue
            text = _read(os.path.join(d, f))
            if "Mapping(" not in text:
                continue
            rel = os.path.relpath(os.path.join(d, f), base).replace("\\", "/")
            files[rel] = _sha(text)
            cls = text.index("class ")
            pre = re.search(r'@RequestMapping\("([^"]+)"\)', text[:cls])
            for mo in re.finditer(r"@GetMapping\(([^)]*)\)", text):
                ln = text.count("\n", 0, mo.start()) + 1
                for p in re.findall(r'"(/[^"]*)"', mo.group(1)):
                    items.append({"pattern": (pre.group(1) if pre else "") + p, "source": "S", "ref": f"{rel}:{ln}"})
    doc = "https://docs.spring.io/spring-boot/reference/actuator/endpoints.html"
    for p in ("/actuator", "/actuator/health", "/actuator/health/{path}", "/actuator/info"):
        items.append({"pattern": p, "source": "S", "ref": f"{doc} (Spring Boot 4.2.0; pom.xml spring-boot-starter-actuator)"})
    return items, files


def petstore3(root):
    """Spec OpenAPI trong image (sha kiem) + rootPath cua inflector.yaml; tai lieu spec do swagger-inflector phuc vu;
    trang HTML trong server.war (docroot, nhom F)."""
    pin = PINS["petstore3"]
    base = os.path.join(root, pin["dir"])
    with open(os.path.join(base, pin["spec"]), "rb") as fh:
        raw = fh.read()
    if hashlib.sha256(raw).hexdigest() != pin["spec_sha256_image"]:
        raise SystemExit("petstore3: openapi.yaml khac ban trong image ghim")
    doc = yaml.safe_load(raw)
    inf = _read(os.path.join(base, "inflector.yaml"))
    prefix = yaml.safe_load(inf)["rootPath"] + doc["servers"][0]["url"]
    items = [{"pattern": prefix + p, "source": "S", "ref": f"image /swagger-petstore/openapi.yaml paths[{p}]"}
             for p, ops in sorted(doc["paths"].items()) if "get" in ops]
    items += [{"pattern": f"{prefix}/openapi.{x}", "source": "S",
               "ref": "inflector.yaml swaggerUrl + entityProcessors (swagger-inflector phuc vu spec)"} for x in ("json", "yaml")]
    items += [{"pattern": "/" + f, "source": "F", "ref": f"image /swagger-petstore/server.war!/{f or 'index.html'}"}
              for f in ("", "index.html", "oauth2-redirect.html")]
    return items, {pin["spec"]: pin["spec_sha256_image"], "inflector.yaml": _sha(inf)}


def gitea(root):
    """Image Gitea ghim chay voi INSTALL_LOCK = true (generate.py + gitea_seed.sh) -> routers.NormalRoutes(). Bo dung GT kiem
    INSTALL_LOCK va commit mau trong container (fail-fast). Doc Group/Combo/PathGroup long nhau: go_routes.Walker."""
    text = {f: _read(os.path.join(root, PINS["gitea"]["dir"], f)) for f in GITEA_FILES}
    w = Walker(text, GITEA_AUTH_MW, GITEA_EXTERNAL)
    for rel, fn, prefix in GITEA_MOUNTS:
        w.func(rel, fn, prefix)
    return list(w.out.values()), {f: _sha(t) for f, t in text.items()}


def build(root):
    out = {"schema": "range-v2/gt3-sources-heldout/1", "pins": PINS, "files_sha256": {}, "apps": {}}
    for app, fn in (("petclinic", petclinic), ("petstore3", petstore3), ("gitea", gitea)):
        items, files = fn(root)
        seen, keep = set(), []
        for it in items:
            if it["pattern"] not in seen:
                seen.add(it["pattern"])
                keep.append(it)
        out["apps"][app], out["files_sha256"][app] = keep, files
    return out


if __name__ == "__main__":
    data = build(sys.argv[1])
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, OUT)
    print({a: len(v) for a, v in data["apps"].items()})
