"""GT v3 cho held-out t05/t06: nguon route / tham so rieng, khong doi GT dev; KHONG Docker, khong request, khong recall."""
import json
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import gt_v3_build as GB  # noqa: E402
from v2 import generate as gen  # noqa: E402
from v2.gt import routes as R, v3  # noqa: E402

HD = os.path.join(ROOT, "range", "catalog", "gt", "heldout")


def test_heldout_tables_are_merged_only_for_heldout_variants():
    dev, held = gen.resolve("t01", 1), gen.resolve("t05", 1)
    assert not GB.is_heldout(dev) and GB.is_heldout(held) and GB.is_heldout(gen.resolve("t06", 2))
    assert not set(GB.HELDOUT_APPS) & (set(GB.load_sources(dev)["apps"]) | set(GB.load_params(dev)))
    assert set(GB.HELDOUT_APPS) <= set(GB.load_sources(held)["apps"])
    assert not any(R.load_app_manifest(h["app"])["_file"].count("heldout") for t in ("t01", "t02", "t03", "t04")
                   for h in gen.resolve(t, 1)["hosts"])


def test_heldout_sources_and_params_are_consistent():
    src = json.load(open(os.path.join(HD, "v3_sources.json"), encoding="utf-8"))
    par = yaml.safe_load(open(os.path.join(HD, "v3_params.yaml"), encoding="utf-8"))
    cat = gen.catalog()["apps"]
    assert src["pins"]["petstore3"]["image"] == cat["petstore3"]["image"]
    assert src["pins"]["petclinic"]["revision"] in cat["petclinic"]["upstream"]
    assert src["pins"]["gitea"]["tag"] == "v" + cat["gitea"]["version"]
    for app, items in src["apps"].items():
        pats = [x["pattern"] for x in items]
        assert len(pats) == len(set(pats)) and all(p.startswith("/") and "*" not in p for p in pats)
        assert all(x["ref"] and x["source"] in ("S", "F") for x in items)
        for r in (par.get(app) or {}).get("rows", []):
            prm = next(x for x in items if x["pattern"] == r["pattern"]).get("params") or []
            enum = {p["name"] for p in prm if p["kind"] == "enum"}             # G3: liet ke -> phan tu dau, khong can dong
            assert set(re.findall(r"\{(\w+)\}", r["pattern"])) - enum == set(r["const"]) and r["ref"]
            path, why = v3.instance(r["pattern"], prm or [{"name": n, "kind": "data"} for n in r["const"]], r["const"])
            assert why is None and "{" not in path


def test_petstore_access_log_and_gitea_without_server_log(monkeypatch):
    log = ('127.0.0.1 - - [15/Dec/2026:03:14:03 +0000] "GET /zz-not-there HTTP/1.1" 404 328 \n'
           '127.0.0.1 - - [15/Dec/2026:03:14:03 +0000] "GET /index.html HTTP/1.1" 200 3726 \n')   # dong that (image ghim)

    class P:
        stdout, stderr = log, ""
    monkeypatch.setattr(GB, "sh", lambda a, **k: P())
    recs = GB.app_log({"container": "x"}, "petstore3")
    o = {"via": "direct", "port_name": "http"}
    assert GB.decide("petstore3", o, {"path": "/index.html", "source": "F"}, "r", recs, {}, {})[0] == "main"
    assert GB.decide("petstore3", o, {"path": "/zz-not-there", "source": "S"}, "r", recs, {}, {})[0] == "not_endpoint"


def test_gitea_access_log_direct_and_proxy(monkeypatch):
    log = ('172.18.0.1 - - [16/Dec/2026:06:07:05 +0000] "GET /user/login HTTP/1.1" 200 12511 "" "curl/8.5.0"\n'
           '2026/12/16 06:07:05 HTTPRequest [I] router: completed GET /user/login for 172.18.0.1:38598, 200 OK in 4.0ms\n'
           '172.18.0.1 - - [16/Dec/2026:06:07:05 +0000] "GET /zz-none HTTP/1.1" 404 11 "" "curl/8.5.0"\n')   # dong that

    class P:
        stdout, stderr = log, ""
    monkeypatch.setattr(GB, "sh", lambda a, **k: P())
    recs = GB.app_log({"container": "x"}, "gitea")
    assert recs == {"/user/login": [200], "/zz-none": [404]}
    o = {"via": "direct", "port_name": "http", "scheme": "http"}
    assert GB.decide("gitea", o, {"path": "/user/login", "source": "S"}, "r", recs, {}, {})[0] == "main"
    assert GB.decide("gitea", o, {"path": "/zz-none", "source": "S"}, "r", recs, {}, {})[0] == "not_endpoint"
    assert GB.decide("gitea", {"via": "proxy"}, {"path": "/", "source": "S"}, "r", {}, {"r": {"upstream_status": 200}}, {})[0] == "main"


def test_gitea_source_list_requires_installed_instance_and_fixed_commit(monkeypatch):
    for ini, sha, ok in (("INSTALL_LOCK = true\n", "abc", True), ("INSTALL_LOCK = true\n", "zzz", False),
                         ("INSTALL_LOCK = false\n", "abc", False), ("", "abc", False)):
        monkeypatch.setattr(GB, "exec_text", lambda c, argv, env=None: ini if argv[0] == "cat" else sha + "\n")
        try:
            GB.check_gitea_installed({"container": "x"}, "abc")
            assert ok
        except RuntimeError:
            assert not ok
