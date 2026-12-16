"""TASK 43: route Gitea tu ma nguon Go, du lieu mau co dinh, bo dem Prometheus, Zeek cho MinIO console. Khong Docker."""
import json
import os
import re
import subprocess
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import gt_v3_apply as AP  # noqa: E402
import gt_v3_build as GB  # noqa: E402
from v2 import generate as gen  # noqa: E402
from v2.gt import build as B, routes as R, v3  # noqa: E402
from v2.gt.go_routes import Walker, convert  # noqa: E402

HD = os.path.join(ROOT, "range", "catalog", "gt", "heldout")
DEV = {("t01", 1): "e8249791", ("t01", 2): "10e81be9", ("t02", 1): "555a0835", ("t02", 2): "daf88154",
       ("t03", 1): "59c2b5fb", ("t03", 2): "244984f5", ("t04", 1): "684a067f", ("t04", 2): "f6217328"}

GO = '''
func Routes() {
	// m.Get("/comment", x)
	m.Get("/", Home)
	add := func() { m.Get("/{id}", H); m.Post("/x", H) }
	m.Group("/a", func() {
		m.Get("", mw(), H)
		m.Combo("/c", reqSignIn).Get(A).
			Post(B)
		add()
		if cond {
			m.Methods("HEAD,GET", "/m/{t:tar|zip}/*", H)
		}
	}, reqSignIn, other(func() { m.Get("/trong-middleware", H) }))
	m.Group("/b/{type:issues}", add, opt)
	m.Any("/any/", H)
	m.PathGroup("/p/*", func(g *G) {
		g.MatchPath("GET", "/<ref:*>/status", H)
		g.MatchPath("POST", "/<ref:*>/no", H)
	})
	m.Get("/{s:([a-f0-9]{7,64})$}.diff", H)
	ext(m, reqSignIn)
}
func Ext(m *R) {
	m.Get("/ext", H)
}
'''


def test_walker_nested_groups_combo_closures_and_auth():
    w = Walker({"f.go": GO}, ("reqSignIn",), {"ext": ("f.go", "Ext")})
    w.func("f.go", "Routes", "")
    got = {p: bool(i["auth"]) for p, i in w.out.items()}
    assert got == {"/": False, "/a": True, "/a/c": True, "/a/{id}": True, "/a/m/{t}/{tail}": True, "/b/issues/{id}": False,
                   "/any": False, "/p/{ref}/status": False, "/{s}.diff": False, "/ext": True}
    assert w.out["/a/m/{t}/{tail}"]["params"][0] == {"name": "t", "kind": "enum", "alts": ["tar", "zip"]}
    assert w.out["/a/c"]["ref"] == "f.go:8"


def test_dev_manifests_unchanged_and_heldout_diff_is_gitea_only():
    assert {k: gen.manifest_hash(gen.resolve(*k))[:8] for k in DEV} == DEV
    old = {("t05", 1): "542461226878", ("t05", 2): "a61a1e74ee34", ("t06", 1): "d9a5f37bf480", ("t06", 2): "4b6f126a746e"}
    for k, h in old.items():
        m = gen.resolve(*k)
        assert m["seed_data"]["git"]["install_lock"] is True
        assert gen.manifest_hash(m)[:12] != h
        del m["seed_data"]["git"]                      # bo dung phan Gitea -> manifest cu, tung byte
        assert gen.manifest_hash(m)[:12] == h


def test_seed_script_is_generic_and_opens_port_last():
    s = open(gen.GITEA_SEED, encoding="utf-8").read()
    assert s.index("HTTP_ADDR=127.0.0.1") < s.index("admin user create") < s.index("HTTP_ADDR=0.0.0.0") < s.rindex("exec /usr/bin/s6-svscan")
    assert not re.search(r"https?://(?!127\.0\.0\.1)", s)
    assert gen._sha(gen.GITEA_SEED) == gen.resolve("t05", 1)["seed_data"]["git"]["script_sha256"]


def test_gitea_access_log_only_in_gt3_build(tmp_path):
    for gt3 in (False, True):
        out, m, _ = gen.build("t05", 1, str(tmp_path / str(gt3)), certs=False, et_open=False, gt3=gt3)
        svc = yaml.safe_load(open(os.path.join(out, "docker-compose.yml"), encoding="utf-8"))["services"]["v2_git"]
        assert ("GITEA__log__logger_0x2E_access_0x2E_MODE" in svc["environment"]) is gt3
        assert svc["environment"]["GITEA__security__INSTALL_LOCK"] == "true" and svc["cap_drop"]


def test_gitea_params_cover_only_seeded_objects():
    src = {x["pattern"]: x for x in json.load(open(os.path.join(HD, "v3_sources.json"), encoding="utf-8"))["apps"]["gitea"]}
    par = yaml.safe_load(open(os.path.join(HD, "v3_params.yaml"), encoding="utf-8"))["gitea"]
    for r in par["rows"]:
        c = r["const"]
        assert c.get("username") == ("user2" if "reponame" in c else "user1") or "username" not in c
        assert c.get("reponame", "repo1") == "repo1" and "/pulls/{index}" not in r["pattern"]
        path, why = v3.instance(r["pattern"], src[r["pattern"]]["params"], c)
        assert why is None and "{" not in path
    assert src["/user/settings"]["auth"] == ["reqSignIn"] and src["/user/login"]["auth"] == []
    assert src["/api/v1/user"]["auth"] == ["reqToken"] and src["/-/admin"]["auth"] == ["adminReq"]


def test_tail_pattern_matches_deep_paths_in_scorer_regex():
    rx = R.pattern_regex("/{username}/{reponame}/src/branch/**")
    assert rx.match("/user2/repo1/src/branch/main") and rx.match(R.normalize_route("/user2/repo1/src/branch/main/a/b.md"))
    assert not rx.match("/user2/repo1/src/tag/x")
    assert B.endpoint_url("http://g.example.lab:3000", "/a/**").endswith("/a/**")
    assert convert("/x/*")[0] == "/x/{tail}"


class FakeOracle:
    """Mo phong Prometheus: bo dem tang SAU khi trang /metrics duoc ve; tu scrape chen them 1 lan /metrics."""
    H = {"/": ("/", "302"), "/version": ("/version", "200"), "/metrics": ("/metrics", "200"),
         "/api/v1/label/x/values": ("/api/v1/label/:name/values", "200"), "/boom": ("/static/*filepath", "404")}

    def __init__(self):
        self.c = {("/metrics", "200"): 5, ("/", "302"): 1}

    def run(self, plan):
        res = {}
        for i, r in enumerate(plan):
            res[r["rid"]] = {"status": 200, "body_head": "\n".join(
                f'prometheus_http_requests_total{{code="{c}",handler="{h}"}} {v}' for (h, c), v in self.c.items())}
            k = self.H.get(r["path"])
            if k:
                self.c[k] = self.c.get(k, 0) + 1
            if i == 2:
                self.c[("/metrics", "200")] += 1
        return res


def test_prometheus_counter_evidence_per_handler():
    reqs = [{"rid": p, "path": p, "headers": {}} for p in ("/", "/version", "/metrics", "/api/v1/label/x/values", "/boom", "/none")]
    res, ev = GB.prom_evidence(FakeOracle(), reqs)
    assert set(res) == {r["rid"] for r in reqs}
    d = lambda p, pat=None: GB.decide("prometheus", {"via": "direct"}, {"path": p, "pattern": pat or p, "source": "S"}, p, {}, {}, {},
                                      prom=ev, wire={})[0]
    assert [d("/"), d("/version"), d("/metrics"), d("/api/v1/label/x/values", "/api/v1/label/{name}/values")] == ["main"] * 4
    assert d("/boom") == "not_endpoint" and d("/none") == "undetermined"
    # luat cu (GT dev da khoa): khong truyen bang chung -> khong xac dinh nhu truoc
    assert GB.decide("prometheus", {"via": "direct"}, {"path": "/", "pattern": "/", "source": "S"}, "/", {}, {}, {})[0] == "undetermined"


def test_minio_console_zeek_evidence(tmp_path):
    z = tmp_path / "zeek" / "logs"
    z.mkdir(parents=True)
    f = ["ts", "id.orig_h", "id.resp_h", "id.resp_p", "method", "uri", "status_code"]
    rows = [("100.0", "10.10.250.6", "10.10.0.5", "9001", "GET", "/api/v1/login", "200"),
            ("100.1", "10.10.250.6", "10.10.0.5", "9001", "GET", "/api/v1/session", "403"),
            ("100.2", "10.10.250.5", "10.10.0.5", "9001", "GET", "/khac", "200"),       # khong phai oracle
            ("50.0", "10.10.250.6", "10.10.0.5", "9001", "GET", "/cu", "200"),           # truoc phien oracle
            ("100.3", "10.10.250.6", "10.10.0.5", "9000", "GET", "/api", "200")]         # cong khac
    (z / "http.log").write_text("#fields\t" + "\t".join(f) + "\n" + "\n".join("\t".join(r) for r in rows) + "\n", encoding="utf-8")
    w = GB.zeek_http(str(tmp_path), "10.10.0.5", 9001, "10.10.250.6", 90)
    assert w == {"/api/v1/login": [200], "/api/v1/session": [403]}
    o = {"via": "direct", "scheme": "http", "port_name": "console"}
    d = lambda p, org=o, **k: GB.decide("minio", org, {"path": p, "source": "S", "port_name": "console"}, "r", {}, {}, {}, **k)[0]
    assert d("/api/v1/login", wire=w, prom={}) == "main" and d("/api/v1/session", wire=w, prom={}) == "auth_only"
    assert d("/api/v1/login") == "undetermined"                                            # luat cu
    assert d("/api/v1/login", dict(o, scheme="https"), wire=w, prom={}) == "undetermined"     # TLS: khong dung duoc


def test_gitea_auth_middleware_rule_and_dev_apply_untouched():
    m = gen.resolve("t05", 1)
    o = R.origin_key(next(x for x in R.origins(m) if x["app"] == "gitea"))
    row = lambda p, t, st, loc=None: {"origin": o, "app": "gitea", "path": p, "pattern": p, "tier": t, "reason": "x", "ref": "r",
                                      "oracle_status": st, "oracle_location": loc}
    src, _, _ = AP.load_inputs()
    assert "gitea" not in src["apps"]
    out, rep = AP.retier([row("/user/settings", "main", 303, "/user/login"), row("/user/login", "main", 200),
                          row("/issues", "not_endpoint", 404)], m, src)
    assert [r["tier"] for r in out] == ["auth_only", "main", "not_endpoint"]
    assert rep["gitea"] == {"rows": 2, "agree": 2, "mismatch": [], "changed": 1}


def test_locked_dev_gt_reproduces_with_current_apply():
    """GT dev da khoa: ap lai A-E bang ma hien tai tren gt_v3.json + audit da commit -> dung final_key da commit."""
    base = os.path.join(ROOT, "exports", "gt_v3", "may-nha")
    src, hdr, rules = AP.load_inputs()
    n = 0
    for (t, s) in DEV:
        d = os.path.join(base, f"{t}-s{s}", "run1")
        gt = json.load(open(os.path.join(d, "gt_v3.json"), encoding="utf-8"))
        audit = [json.loads(x) for x in open(os.path.join(d, "audit.jsonl"), encoding="utf-8")]
        fin, _, _ = AP.finalize(gt, audit, gen.resolve(t, s), gen.catalog(), src, hdr, rules)
        assert AP.final_key(fin) == AP.final_key(json.load(open(os.path.join(d, "gt_v3_final.json"), encoding="utf-8")))
        n += 1
    assert n == 8
