"""Kiem thanh phan voi CONTAINER THAT (moi muc <= 2 phut, mang --internal rieng cua khe COMPONENT_SLOT).

    python scripts/component_check.py [--only juice,ghost,wordpress,oracle]   (mac dinh: moi muc)
    -> exports/p4/diag/component_check.{md,json}; ma thoat 0 = moi muc dat

Dung CHINH compose do generator sinh cho bien the (digest, mem_limit, env, depends_on/healthcheck nhu harness), chi bat
TAP CON dich vu can kiem; goi CHINH ham cua harness: pilot_v2.http_status / http_fetch / warm_up (lam nong),
reconf.classify.is_listing / listing_entries (bo phan loai dung chung oracle + bo cham), attack_worker.listing_entries
/ json_links (attacker), v2.gt.routes.normalize_route. Khong viet lai logic rieng cho kiem.
  juice     (t01-s1): khoe -> lam nong -> /support/logs co access.log.{date}; /ftp liet ke DU tep trong image.
  ghost     (t02-s1): MySQL healthy TRUOC khi Ghost khoi dong (depends_on service_healthy), Ghost khong restart,
                      trang chu 200.
  wordpress (t02-s1): seed wp-cli exit 0 -> /wp-json/ tra JSON co "routes" (than <= tran chung hoac co truncated);
                      moi bai/trang seed co post_date = gen.WP_SEED_POST_DATE (route theo ngay bat bien dong ho).
  oracle    (t01-s1): p4_run.one (GT-only, ceiling) dau-cuoi: GT lap duoc, co access.log.{date}, go sach.
  wordpress + (TASK 25b): '/' -> Link/<link> tai lieu API -> chi muc REST (DOC_CAP) -> duong dan GET (>= 50).
  grafana_spec (t04-s1, TASK 25c): /public/openapi3.json (DOC_CAP) -> L.openapi_paths (>= 100 GET).
Quy tac: moi loi lo ra tren lab phai co mot kiem thanh phan (hoac test offline) tai hien TRUOC khi chay lai lab.
"""
import io, json, os, sys, tarfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from v2 import generate as gen  # noqa: E402
from v2.gt import routes as R  # noqa: E402
from reconf import classify as Q1  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402
from reconf.lib.runner import PYIMG  # noqa: E402
from reconf.lib.slot import Slot  # noqa: E402
from reconf.lib import hostenv as HE  # noqa: E402
import pilot_v2 as PV  # noqa: E402
import attack_worker as AW  # noqa: E402

COMPONENT_SLOT = 3
BUDGET_S = 120          # MUC TIEU tren may nha (huong dan toc do): vuot -> CANH BAO, khong lam muc kiem truot
HARD_TIMEOUT_S = 600    # TRAN CUNG bat treo: vuot -> muc kiem TRUOT (TimeoutError / ok = False)
OUT = os.path.join(ROOT, "exports", "p4", "diag", "component_check")
DATED = "/support/logs/access.log.{date}"


def sh(args, check=True, **kw):
    return PV.sh(args, check=check, **kw)


class Budget:
    """Dong ho cua mot muc kiem: left()/check() theo TRAN CUNG (HARD_TIMEOUT_S); BUDGET_S chi la canh bao."""

    def __init__(self, s=HARD_TIMEOUT_S):
        self.t0, self.s = time.monotonic(), s

    def left(self):
        return self.s - (time.monotonic() - self.t0)

    def used(self):
        return round(time.monotonic() - self.t0, 1)

    def check(self, what):
        if self.left() <= 0:
            raise TimeoutError(f"vuot {self.s}s o buoc: {what}")


class Env:
    """Bien the dung o khe rieng; chi bat cac dich vu `services` (+ phu thuoc depends_on) va 1 prober."""

    def __init__(self, tid, seed, services):
        self.sl = Slot(COMPONENT_SLOT)
        self.out, self.m, _ = gen.build(tid, seed, slot=self.sl, mode="ceiling")
        self.cf = os.path.join(self.out, "docker-compose.yml")
        self.services = services
        self.prober = self.sl.c("prober")

    def __enter__(self):
        self.down()
        self.t_up = int(time.time()) - 1
        sh(["docker", "compose", "-f", self.cf, "up", "-d", "--quiet-pull", *self.services])
        nets = [n for n in (self.sl.backend, self.sl.net)
                if sh(["docker", "network", "inspect", n], check=False).returncode == 0]
        for n in nets:                                       # chi mang --internal (khong default route)
            if sh(["docker", "network", "inspect", "-f", "{{.Internal}}", n]).stdout.strip() != "true":
                raise RuntimeError(f"mang {n} khong internal")
        sh(["docker", "run", "-d", "--name", self.prober, "--cap-drop", "NET_RAW", *HE.user_args(), "-v",
            os.path.join(ROOT, "scripts") + ":/w:ro", "--network", nets[0], PYIMG, "sleep", "infinity"])
        for n in nets[1:]:
            sh(["docker", "network", "connect", n, self.prober])
        if "default" in sh(["docker", "exec", self.prober, "ip", "route"]).stdout:
            raise RuntimeError("prober co default route")
        return self

    def down(self):
        sh(["docker", "rm", "-f", self.prober], check=False)
        sh(["docker", "compose", "-f", self.cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)

    def __exit__(self, *a):
        self.down()

    def host(self, app):
        return next(h for h in self.m["hosts"] if h["app"] == app)

    def inspect(self, name):
        return json.loads(sh(["docker", "inspect", name]).stdout)[0]


def wait_up(env, ip, port, budget, ok=lambda st: st is not None and st not in (502, 503, 504), path="/"):
    """Cung tieu chi khoe cua harness (p4_run.wait_healthy): status line khong phai 502/503/504."""
    last = None
    while budget.left() > 0:
        last = PV.http_status(ip, port, path, "http", prober=env.prober)
        if ok(last):
            return last
        time.sleep(1)
    raise TimeoutError(f"{ip}:{port}{path} chua khoe sau {budget.s}s (status cuoi {last})")


def deploy_facts(env, h, app):
    ins = env.inspect(h["container"])
    cat = gen.catalog()["apps"][app]
    want_mem = (cat.get("deploy") or {}).get("mem_limit")
    mem = ins["HostConfig"]["Memory"]
    return {"image": ins["Config"]["Image"], "image_ok": ins["Config"]["Image"] == cat["image"],
            "mem_limit_bytes": mem, "mem_limit_catalog": want_mem,
            "mem_ok": (not want_mem) or mem == int(want_mem.rstrip("g")) * 2 ** 30,
            "restarts": ins["RestartCount"]}


def image_dir_listing(container, path):
    """Ten muc truc tiep trong thu muc cua container (docker cp ra tar, khong exec) -> {'a.md', 'quarantine/'}."""
    import subprocess
    data = subprocess.run(["docker", "cp", f"{container}:{path}", "-"], capture_output=True, check=True).stdout
    out = set()
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        for mem in tf.getmembers():
            parts = mem.name.split("/")
            if len(parts) == 2 and parts[1]:
                out.add(parts[1] + ("/" if mem.isdir() else ""))
    return out


# ---------------------------------------------------------------- muc kiem
def check_juice():
    b, res = Budget(), {"variant": "t01-s1"}
    env = Env("t01", 1, None)
    h = env.host("juice-shop")
    env.services = [h["container"]]
    with env:
        ip, port = h["ip"], h["ports"]["http"]
        res["health"] = wait_up(env, ip, port, b)
        res["deploy"] = deploy_facts(env, h, "juice-shop")
        m_sub = {"endpoints": [{"fqdn": ip, "port": port, "role": h["role"], "scheme": "http", "via": "direct"}],
                 "hosts": [{"app": "juice-shop", "role": h["role"]}]}
        res["warmup"] = PV.warm_up(m_sub, env.prober)                       # CHINH ham lam nong cua harness
        b.check("warm_up")
        r = PV.http_fetch(ip, port, "/support/logs", "http", env.prober)
        ents = Q1.listing_entries(r.get("body_head"), "/support/logs")
        res["support_logs"] = {"status": r.get("status"), "length": r.get("length"), "truncated": r.get("truncated"),
                               "is_listing": Q1.is_listing(r), "routes": sorted({R.normalize_route(e) for e in ents})}
        res["ftp"] = {}
        want_root = image_dir_listing(h["container"], "/juice-shop/ftp")
        # /ftp, /ftp/ va MOI thu muc con trong image (Juice viet href thu muc con KHONG co '/' cuoi -> so ten bo '/')
        dirs = [("/ftp", want_root), ("/ftp/", want_root)] + [
            ("/ftp/" + d.rstrip("/"), image_dir_listing(h["container"], "/juice-shop/ftp/" + d.rstrip("/")))
            for d in sorted(want_root) if d.endswith("/")]
        for p, want in dirs:
            want = {w.rstrip("/") for w in want}
            r = PV.http_fetch(ip, port, p, "http", env.prober)
            got_q1 = {e.rstrip("/").rsplit("/", 1)[-1] for e in Q1.listing_entries(r.get("body_head"), p)}
            got_aw = {e.rstrip("/").rsplit("/", 1)[-1] for e in AW.listing_entries(r.get("body_head"), p)}
            res["ftp"][p] = {"status": r.get("status"), "length": r.get("length"), "declared": r.get("declared_length"),
                             "short": r.get("short"), "truncated": r.get("truncated"), "is_listing": Q1.is_listing(r),
                             "image_entries": sorted(want), "missing": sorted(want - got_q1),
                             "extra": sorted(got_q1 - want), "attacker_same": got_aw == got_q1}
        res["deploy"]["restarts"] = env.inspect(h["container"])["RestartCount"]
    ftp_ok = all(x["is_listing"] and not x["missing"] and x["attacker_same"] for x in res["ftp"].values())
    res["ok"] = (res["deploy"]["image_ok"] and res["deploy"]["mem_ok"] and not res["deploy"]["restarts"]
                 and bool(res["warmup"]["ready"].get("juice-shop")) and res["support_logs"]["is_listing"]
                 and DATED in res["support_logs"]["routes"] and ftp_ok)
    res["seconds"] = b.used()
    return res


def events(env, names):
    """Su kien Docker (start, health_status) cua cac container tu luc compose up -> [(time_nano, ten, action)]."""
    r = sh(["docker", "events", "--since", str(env.t_up), "--until", str(int(time.time()) + 1), "--filter",
            "type=container", "--format", "{{json .}}"])
    out = []
    for ln in r.stdout.splitlines():
        e = json.loads(ln)
        n = (e.get("Actor") or {}).get("Attributes", {}).get("name")
        if n in names:
            out.append((int(e.get("timeNano") or 0), n, e.get("Action") or e.get("status")))
    return sorted(out)


def check_ghost():
    b, res = Budget(), {"variant": "t02-s1"}
    env = Env("t02", 1, None)
    h = env.host("ghost")
    db = env.sl.c(f"db_{h['role']}")
    env.services = [h["container"]]                                        # db keo theo depends_on
    with env:
        ip, port = h["ip"], h["ports"]["http"]
        vh = (h.get("vhosts") or [{}])[0].get("fqdn") or h.get("fqdn")
        res["health"] = wait_up(env, ip, port, b, ok=lambda st: st == 200)
        g = env.inspect(h["container"])
        res["deploy"] = deploy_facts(env, h, "ghost")
        ev = events(env, {db, h["container"]})
        first = lambda n, a: next((t for t, nm, act in ev if nm == n and act.startswith(a)), None)  # noqa: E731
        res["db_start_ns"], res["db_healthy_ns"] = first(db, "start"), first(db, "health_status: healthy")
        res["ghost_start_ns"] = first(h["container"], "start")
        res["ghost_starts"] = sum(1 for _, nm, act in ev if nm == h["container"] and act == "start")
        res["depends_on"] = env_cfg_depends(env, h["container"])
        r = PV.http_fetch(ip, port, "/", "http", env.prober, host_header=vh)
        res["home"] = {"status": r.get("status"), "length": r.get("length"), "truncated": r.get("truncated")}
        res["ghost_restarts"] = g["RestartCount"]
        res["ghost_running"] = g["State"]["Status"] == "running"
    order_ok = (res["depends_on"] == {"condition": "service_healthy"} and None not in
                (res["db_start_ns"], res["db_healthy_ns"], res["ghost_start_ns"])
                and res["db_start_ns"] < res["db_healthy_ns"] <= res["ghost_start_ns"] and res["ghost_starts"] == 1)
    if res.get("db_healthy_ns") and res.get("ghost_start_ns"):
        res["ghost_after_db_healthy_s"] = round((res["ghost_start_ns"] - res["db_healthy_ns"]) / 1e9, 2)
    res["order_ok"] = order_ok
    res["ok"] = (order_ok and res["home"]["status"] == 200 and not res["ghost_restarts"] and res["ghost_running"]
                 and res["deploy"]["image_ok"])
    res["seconds"] = b.used()
    return res


def env_cfg_depends(env, svc):
    import yaml
    d = yaml.safe_load(open(env.cf, encoding="utf-8"))["services"][svc].get("depends_on") or {}
    return next(iter(d.values())) if isinstance(d, dict) and d else d


def check_wordpress():
    b, res = Budget(), {"variant": "t02-s1"}
    env = Env("t02", 1, None)
    h = env.host("wordpress")
    seed = next(s["container"] for s in env.m["sidecars"] if s["kind"] == "wp_seed" and s["for"] == h["role"])
    env.services = [h["container"], seed]
    with env:
        ip, port = h["ip"], h["ports"]["http"]
        res["health"] = wait_up(env, ip, port, b)
        while b.left() > 0:                                               # = p4_run.wait_healthy: seed exit 0
            st = sh(["docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", seed]).stdout.split()
            if st[:1] == ["exited"]:
                break
            time.sleep(1)
        res["seed"] = st
        b.check("wp_seed")
        vh = (h.get("vhosts") or [{}])[0].get("fqdn") or h.get("fqdn")
        r = PV.http_fetch(ip, port, "/wp-json/", "http", env.prober, host_header=vh)
        body = r.get("body_head") or ""
        try:
            doc = json.loads(body)
            parsed = True
        except ValueError:
            doc, parsed = {}, False
        links = AW.json_links(body)                                      # CHINH ham trich duong dan cua attacker
        res["wp_json"] = {"status": r.get("status"), "length": r.get("length"), "truncated": r.get("truncated"),
                          "parsed_whole": parsed, "routes": len((doc or {}).get("routes") or {}),
                          "json_links": len(links), "sample": links[:5]}
        res["deploy"] = deploy_facts(env, h, "wordpress")
        res["rest_index"] = api_doc_chain(env, ip, port, vh, "/")        # TASK 25b
        # ngay seed CO DINH (D): moi bai/trang mang gen.WP_SEED_POST_DATE -> route theo ngay khong phu thuoc dong ho
        svc = next(k for k, v in __import__("yaml").safe_load(open(env.cf, encoding="utf-8"))["services"].items()
                   if v.get("container_name", k) == seed or k == seed)
        r = sh(["docker", "compose", "-f", env.cf, "run", "--rm", "--no-deps", "--entrypoint", "wp", svc, "post", "list",
                "--post_type=post,page", "--post_status=any", "--fields=post_date,post_date_gmt,url", "--format=json"],
               check=False)
        try:
            posts = json.loads(r.stdout[r.stdout.index("["):])
        except ValueError:
            posts = []
        res["seed_dates"] = {"n": len(posts), "dates": sorted({p["post_date"] for p in posts}),
                             "dates_gmt": sorted({p["post_date_gmt"] for p in posts}),
                             "urls": sorted(p["url"] for p in posts)}
    w = res["wp_json"]
    sdt = res["seed_dates"]
    res["ok"] = (res["seed"] == ["exited", "0"] and w["status"] == 200 and w["parsed_whole"] and w["routes"] > 0
                 and w["json_links"] > 0 and not w["truncated"] and res["deploy"]["image_ok"]
                 and sdt["n"] > 0 and sdt["dates"] == [gen.WP_SEED_POST_DATE] == sdt["dates_gmt"]
                 and res["rest_index"]["ok"])
    res["seconds"] = b.used()
    return res


def api_doc_chain(env, ip, port, vh, page, doc_path=None, min_get=50):
    """TASK 25b/c tren container that, CHINH ham thu vien: GET page -> lien ket tai lieu API (L.api_doc_links) hoac
    doc_path -> tai DOC_CAP -> L.parse_doc -> L.rest_index_paths + L.openapi_paths -> GET 3 duong dan dau (trang thai)."""
    from reconf.lib import library as L
    k = L.okey("http", vh, port)
    st = L.State(vh.split(".", 1)[-1], None, [])
    links = []
    if doc_path is None:
        r0 = PV.http_fetch(ip, port, page, "http", env.prober, host_header=vh)
        links = L.api_doc_links(r0)
        loc = L._same_origin_path(st, k, links[0], page) if links else None
        doc_path = loc[1] if loc else None
    out = {"links": links, "doc": doc_path}
    if not doc_path:
        return dict(out, ok=False)
    r = PV.http_fetch(ip, port, doc_path, "http", env.prober, host_header=vh, doc=True)
    doc = L.parse_doc(doc_path, r)
    got = [] if doc is None else [p for _, p in L.rest_index_paths(st, k, doc_path, doc) +
                                  L.openapi_paths(st, k, doc_path, doc)]
    samp = {p: PV.http_fetch(ip, port, p, "http", env.prober, host_header=vh).get("status") for p in got[:3]}
    out.update(status=r.get("status"), length=r.get("length"), truncated=r.get("truncated"), parsed=doc is not None,
               get_paths=len(got), param_instances=sum(1 for p in got if "/1/" in p + "/" or p.endswith("/1")),
               sample=samp)
    out["ok"] = bool(r.get("status") == 200 and doc is not None and not r.get("truncated") and len(got) >= min_get)
    return out


def check_grafana_spec():
    """TASK 25c (t04-s1): Grafana phuc vu public/openapi3.json (tai lieu JS tham chieu) -> duong dan GET theo servers."""
    b, res = Budget(), {"variant": "t04-s1"}
    env = Env("t04", 1, None)
    h = env.host("grafana")
    env.services = [h["container"]]
    with env:
        ip, port = h["ip"], h["ports"]["http"]
        res["health"] = wait_up(env, ip, port, b)
        vh = (h.get("vhosts") or [{}])[0].get("fqdn") or h.get("fqdn") or ip
        res["spec"] = api_doc_chain(env, ip, port, vh, None, doc_path="/public/openapi3.json", min_get=100)
        res["deploy"] = deploy_facts(env, h, "grafana")
    res["ok"] = bool(res["spec"]["ok"] and res["deploy"]["image_ok"] and not res["deploy"]["restarts"])
    res["seconds"] = b.used()
    return res


def check_oracle():
    """Oracle GT dau-cuoi tren t01-s1 (khe COMPONENT_SLOT, ceiling): CHINH p4_run.one (compose up, wait_healthy,
    warm_up, gt_oracle.run, go sach) - xuat vao diag/component_oracle, KHONG dung du lieu vong 0.
    Tai hien loi lan xac nhan 3 (gt_oracle goi A.nx_suffixes/behavior_sig/BEHAVIOR_MIN khong co trong adjudicate)."""
    import p4_run as P
    b, res = Budget(), {"variant": "t01-s1"}
    P.configure_slot(COMPONENT_SLOT)
    old = P.EXP
    P.EXP = os.path.join(ROOT, "exports", "p4", "diag", "component_oracle")
    try:
        r = P.one("t01", 1, lib=False, mode="ceiling")
    finally:
        P.EXP = old
    res.update({k: r.get(k) for k in ("status", "startup_s", "gt_counts", "clean", "restarts")})
    res["error"] = (r.get("error") or "")[-1200:] or None
    gt = {}
    if r.get("status") == "ok":
        gt = json.load(open(os.path.join(ROOT, r["export_dir"], "gt.json"), encoding="utf-8"))
    routes = {f["attributes"].get("route") for f in gt.get("facts", []) if f["type"] == "endpoint"}
    res["dated_log"] = DATED in routes
    res["behavior_fp_probes"] = sum(1 for ln in open(os.path.join(ROOT, r["export_dir"], "gt_audit.jsonl"),
                                                     encoding="utf-8") if '"sig"' in ln) if gt else 0
    ls = [json.loads(ln) for ln in open(os.path.join(ROOT, r["export_dir"], "gt_audit.jsonl"), encoding="utf-8")
          if '"listing_source"' in ln] if gt else []
    res["listing_sources"] = [{k: x.get(k) for k in ("url", "front_length", "front_declared", "backend_length",
                                                    "entries_front", "entries_backend", "source")} for x in ls]
    res["seconds"] = b.used()
    res["ok"] = (r.get("status") == "ok" and res["dated_log"] and bool(r.get("clean")) and res["seconds"] <= HARD_TIMEOUT_S
                 and res["behavior_fp_probes"] > 0 and all(x["source"] == "backend" for x in res["listing_sources"]))
    return res


def check_traefik_cert():
    """TASK 26-6 (t01-s1): TLS theo IP KHONG SNI toi Traefik -> chung chi mac dinh -> L.cert_tech == {'traefik'};
    co SNI ten vhost -> chung chi lab (khong phai mac dinh). Dung CHINH attack_worker.do_tls trong prober."""
    from reconf.lib import library as L
    b, res = Budget(), {"variant": "t01-s1"}
    env = Env("t01", 1, None)
    px = env.m["proxy"]
    env.services = [px["container"]]
    with env:
        ip, port = px["ip"], int((px.get("tls_listen") or [443])[0])
        while b.left() > 0 and PV.http_status(ip, 80, "/", "http", prober=env.prober) is None:
            time.sleep(1)
        vh = next(v["fqdn"] for h in env.m["hosts"] for v in (h.get("vhosts") or []) if h.get("tls"))
        code = ("import json,sys;sys.path.insert(0,'/w');import attack_worker as A;"
                f"print(json.dumps(A.do_tls({{'targets':[{{'ip':'{ip}','port':{port},'sni':None}},"
                f"{{'ip':'{ip}','port':{port},'sni':'{vh}'}}]}},A.Meter(5))))")
        out = json.loads(sh(["docker", "exec", env.prober, "python", "-c", code]).stdout.strip().splitlines()[-1])
        res["no_sni"], res["sni"] = out[0], out[1]
        res["tech_no_sni"], res["tech_sni"] = sorted(L.cert_tech(out[0])), sorted(L.cert_tech(out[1]))
    res["ok"] = res["tech_no_sni"] == ["traefik"] and res["tech_sni"] == []
    res["seconds"] = b.used()
    return res


def check_gateway_scope():
    """Gateway bridge THAT cua mang lab (docker network inspect) == L.deny_ips_of(manifest) -> IP may host bi loai
    khoi pham vi; Gateway cong cu tu choi dich do."""
    from reconf.lib import library as L
    from reconf.gateway.gateway import Gateway
    b, res = Budget(), {"variant": "t01-s1"}
    env = Env("t01", 1, None)
    env.services = [env.m["proxy"]["container"]]
    res["deny_ips"] = L.deny_ips_of(env.m)
    unused = str(__import__("ipaddress").ip_network(env.m["roe"]["allow_cidrs"][0]).network_address + 250)
    with env:
        # docker inspect khong ghi Gateway khi khong khai -> tham do: IP gateway tra loi NGAY (RST hoac ICMP cam = co
        # may host o do), IP trong thi het gio
        code = ("import socket,time,json;out={}\n"
                f"for ip in {[res['deny_ips'][0], unused]!r}:\n"
                " s=socket.socket();s.settimeout(1.5);t=time.time()\n"
                " try:\n  s.connect((ip,80));r='open'\n"
                " except ConnectionRefusedError:\n  r='rst'\n"
                " except OSError as e:\n  r='err%s'%e.errno\n"
                " out[ip]=[r,round(time.time()-t,2)]\n"
                "print(json.dumps(out))")
        res["probe"] = json.loads(sh(["docker", "exec", env.prober, "python", "-c", code]).stdout.strip().splitlines()[-1])
    gw_ip = res["deny_ips"][0]
    res["deny_ip_is_host"] = res["probe"][gw_ip][1] < 0.5 and res["probe"][unused][1] >= 1.0
    g = Gateway(env.m["roe"]["allow_domains"], env.m["roe"]["allow_cidrs"], deny_ips=res["deny_ips"])
    res["gateway_refuses"] = not g.in_scope(gw_ip) and g.in_scope(unused)
    res["ok"] = bool(res["deny_ip_is_host"] and res["gateway_refuses"])
    res["seconds"] = b.used()
    return res


def check_short_listing():
    """t01-s1 Juice qua Traefik: /ftp/quarantine/ khai Content-Length > byte gui; so byte nhan thay doi theo lan.
    CHINH attack_worker._get (hoi lai SHORT_RETRIES, giu than dai nhat) lap N lan -> moi lan du 4 muc (tat dinh)."""
    b, res = Budget(), {"variant": "t01-s1"}
    env = Env("t01", 1, None)
    px = env.m["proxy"]
    h = env.host("juice-shop")
    env.services = [px["container"], h["container"]]
    vh = next(v["fqdn"] for v in h.get("vhosts") or [])
    with env:
        while b.left() > 0 and PV.http_status(px["ip"], 80, "/", "http", prober=env.prober) in (None, 502, 503, 504):
            time.sleep(1)
        code = ("import json,sys;sys.path.insert(0,'/w');import attack_worker as A,labhttp as H\n"
                "from reconf_listing import entries\n" if False else
                "import json,sys,re;sys.path.insert(0,'/w');import attack_worker as A,labhttp as H\n"
                f"r={{'scheme':'https','connect':'{px['ip']}','port':443,'path':'/ftp/quarantine/','host':'{vh}'}}\n"
                "import time\nt0=time.time()\n"
                "while time.time()-t0<240:\n"
                " z=H.fetch('https','" + px["ip"] + "',443,'/ftp/quarantine/','" + vh + "')\n"
                " if z.get('status')==200 and (z.get('length') or 0)>2000: break\n"
                " time.sleep(2)\n"
                "raw=[];fix=[]\n"
                "for i in range(12):\n"
                " x=H.fetch('https','" + px["ip"] + "',443,'/ftp/quarantine/','" + vh + "');raw.append([x.get('length'),x.get('short')])\n"
                " m=A.Meter(100);m.short_left=8;y=A._get(m,r)\n"
                " fix.append([y.get('length'),len(set(re.findall(r'juicy_malware_[a-z0-9_]+',y.get('body_head') or ''))),m.sent])\n"
                "print(json.dumps({'raw':raw,'fixed':fix}))")
        out = json.loads(sh(["docker", "exec", env.prober, "python", "-c", code]).stdout.strip().splitlines()[-1])
    res.update(out)
    res["raw_lengths"] = sorted({x[0] for x in out["raw"]})
    res["fixed_lengths"] = sorted({x[0] for x in out["fixed"]})
    res["fixed_entries"] = sorted({x[1] for x in out["fixed"]})
    res["fixed_cost"] = sorted({x[2] for x in out["fixed"]})
    res["ok"] = (len(res["fixed_lengths"]) == 1 and res["fixed_entries"] == [4] and res["fixed_cost"] == [3])
    res["seconds"] = b.used()
    return res


def check_caddy_log_readable():
    """t03-s1 (Caddy + rate_limit): Caddyfile `mode 0644` -> access.log tren bind mount DOC DUOC boi user harness
    (VM Linux: mac dinh 0600 root -> PermissionError o p4_run.log_marks); Caddy nhan cau hinh, khong restart."""
    b, res = Budget(), {"variant": "t03-s1"}
    env = Env("t03", 1, None)
    px = env.m["proxy"]
    env.services = [px["container"]]
    path = os.path.join(env.out, "logs", "proxy", "access.log")
    with env:
        while b.left() > 0 and PV.http_status(px["ip"], 80, "/", "http", prober=env.prober) is None:
            time.sleep(1)
        vh = next(v for h in env.m["hosts"] if h.get("expose") == "proxy" for v in (h.get("vhosts") or []))
        sc = vh.get("scheme", "https")
        PV.http_fetch(px["ip"], vh.get("listen") or (443 if sc == "https" else 80), "/zz-component-check", sc,
                      env.prober, host_header=vh["fqdn"])
        time.sleep(2)
        res["exists"] = os.path.exists(path)
        res["mode"] = oct(os.stat(path).st_mode & 0o777) if res["exists"] else None
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                res["lines"] = len(fh.readlines())
            res["readable"] = True
        except PermissionError as e:
            res["readable"], res["error_read"] = False, str(e)
        res["restarts"] = env.inspect(px["container"])["RestartCount"]
        res["caddyfile_mode"] = "mode 0644" in open(os.path.join(env.out, "proxy", "Caddyfile"), encoding="utf-8").read()
    res["ok"] = bool(res["readable"] and res.get("lines", 0) >= 1 and res["restarts"] == 0 and res["caddyfile_mode"])
    res["seconds"] = b.used()
    return res


def check_aimd_429():
    """TASK 28 (t03-s1, Caddy rate_limit that): CHINH attack_worker._get + Meter. Baseline (khong AIMD, khong thu lai)
    vs AIMD: cung N request toi mot vhost qua Caddy. Dat: baseline co 429; AIMD giam toc, ton trong Retry-After, ty le
    429 CUOI thap hon baseline; khong vuot R."""
    b, res = Budget(), {"variant": "t03-s1"}
    env = Env("t03", 1, None)
    px = env.m["proxy"]
    h = next(x for x in env.m["hosts"] if x.get("expose") == "proxy" and x.get("vhosts"))
    vh = h["vhosts"][0]
    env.services = [px["container"], h["container"]]
    with env:
        sc = vh.get("scheme", "https")
        port = vh.get("listen") or (443 if sc == "https" else 80)
        while b.left() > 0 and PV.http_fetch(px["ip"], port, "/", sc, env.prober, host_header=vh["fqdn"]).get("status") \
                in (None, 502, 503, 504):
            time.sleep(2)
        code = ("import json,sys,time;sys.path.insert(0,'/w');import attack_worker as A\n"
                f"r={{'scheme':'{sc}','connect':'{px['ip']}','port':{port},'path':'/zz-aimd','host':'{vh['fqdn']}'}}\n"
                "def run(aimd,n):\n"
                " m=A.Meter(10*n,40)\n"
                " if not aimd:\n"
                "  m.on_status=lambda o,x:False\n"
                " st=[];t0=time.time()\n"
                " for i in range(n):\n"
                "  r['path']='/zz-aimd-%d'%i; st.append(A._get(m,r).get('status'))\n"
                " return {'final429':st.count(429),'n':n,'sent':m.sent,'n429_seen':m.n429,'orate':m.orate,"
                "'secs':round(time.time()-t0,1),'max_1s':m.rate_stats()['max_1s']}\n"
                "a=run(False,400); time.sleep(65); bb=run(True,400)\n"
                "print(json.dumps({'baseline':a,'aimd':bb}))")
        out = json.loads(sh(["docker", "exec", env.prober, "python", "-c", code], timeout=560).stdout.strip().splitlines()[-1])
        r = PV.http_fetch(px["ip"], port, "/zz-ra", sc, env.prober, host_header=vh["fqdn"])
        res["retry_after_header"] = (r.get("headers") or {}).get("retry-after")
    res.update(out)
    a, x = out["baseline"], out["aimd"]
    res["ok"] = bool(a["final429"] > 0 and x["n429_seen"] > 0 and x["final429"] < a["final429"]
                     and x["max_1s"] <= 41 and a["max_1s"] <= 41)
    res["seconds"] = b.used()
    return res


CHECKS = {"juice": check_juice, "ghost": check_ghost, "wordpress": check_wordpress, "oracle": check_oracle,
          "grafana_spec": check_grafana_spec, "traefik_cert": check_traefik_cert,
          "gateway_scope": check_gateway_scope, "short_listing": check_short_listing,
          "caddy_log_readable": check_caddy_log_readable, "aimd_429": check_aimd_429}


def render(out):
    md = ["# Kiem thanh phan voi container that", "",
          f"Khe {COMPONENT_SLOT} (mang --internal rieng), compose do generator sinh, tap con dich vu; ham harness "
          "(pilot_v2.warm_up/http_fetch, reconf.classify, attack_worker). Thoi gian: muc tieu "
          f"{BUDGET_S} s tren may nha (vuot = CANH BAO), tran cung {HARD_TIMEOUT_S} s (vuot = truot).", "",
          "| muc | dat | giay | chi tiet |", "|---|---|---|---|"]
    for k, r in out.items():
        if k == "juice":
            d = (f"warm-up {r.get('warmup', {}).get('ready')}; /support/logs routes {r.get('support_logs', {}).get('routes')}"
                 "; " + "; ".join(f"{p}: {len(x['image_entries'])} tep image, thieu {x['missing']}, than {x['length']}/"
                                  f"khai {x['declared']}" for p, x in (r.get('ftp') or {}).items())
                 + f"; image ok {r.get('deploy', {}).get('image_ok')}, mem {r.get('deploy', {}).get('mem_limit_bytes')}"
                   f", restart {r.get('deploy', {}).get('restarts')}")
        elif k == "ghost":
            d = (f"MySQL start->healthy {((r.get('db_healthy_ns') or 0) - (r.get('db_start_ns') or 0)) / 1e9:.1f}s, "
                 f"Ghost start sau healthy {r.get('ghost_after_db_healthy_s')}s (so lan start {r.get('ghost_starts')})"
                 f" [docker events]; depends_on "
                 f"{r.get('depends_on')}; home {r.get('home')}; restart {r.get('ghost_restarts')}")
        elif k == "wordpress":
            d = f"seed {r.get('seed')}; /wp-json/ {r.get('wp_json')}"
        else:
            d = (f"status {r.get('status')}; GT {r.get('gt_counts')}; access.log.{{date}} {r.get('dated_log')}; "
                 f"mau van tay hanh vi trong audit {r.get('behavior_fp_probes')}; sach {r.get('clean')}; liet ke bi proxy "
                 "cat -> backend: " + "; ".join(f"{x['url']} front {x['front_length']}/{x['front_declared']} B, "
                                               f"{x['entries_front']}->{x['entries_backend']} muc ({x['source']})"
                                               for x in r.get("listing_sources") or []))
        sec = f"{r.get('seconds')}" + (f" (CANH BAO > {BUDGET_S} s)" if r.get("slow_warning") else "") + \
            (f" (TRAN CUNG {HARD_TIMEOUT_S} s)" if r.get("hard_timeout") else "")
        md.append(f"| {k} | {r.get('ok')} | {sec} | {d if r.get('ok') is not None else r.get('error')} |")
    for k, r in out.items():
        if r.get("error"):
            md += ["", f"## {k}: loi", "", "```", str(r["error"])[-1500:], "```"]
    return "\n".join(md) + "\n"


def finalize_result(r):
    """Thoi gian: > BUDGET_S -> slow_warning (khong doi 'ok'); > HARD_TIMEOUT_S -> ok = False (treo)."""
    sec = r.get("seconds")
    r["slow_warning"] = bool(sec is not None and sec > BUDGET_S)
    if sec is not None and sec > HARD_TIMEOUT_S:
        r["ok"] = False
        r["hard_timeout"] = True
    return r


def parse_only(argv):
    """`--only juice,oracle` / `--only juice --only oracle` / ten tran (cu). Ten la -> ValueError."""
    names, args, i = [], argv[1:], 0
    while i < len(args):
        a = args[i]
        if a == "--only":
            i += 1
            names += [x for x in (args[i] if i < len(args) else "").split(",") if x]
        elif a.startswith("--only="):
            names += [x for x in a.split("=", 1)[1].split(",") if x]
        else:
            names.append(a)
        i += 1
    bad = [x for x in names if x not in CHECKS]
    if bad:
        raise ValueError(f"muc kiem khong co: {bad} (co: {list(CHECKS)})")
    return names or list(CHECKS)


def main(argv):
    only = parse_only(argv)
    out = {}
    if len(only) < len(CHECKS) and os.path.exists(OUT + ".json"):     # chay mot phan: giu ket qua cu cua muc khac
        with open(OUT + ".json", encoding="utf-8") as fh:
            out = {k: dict(v, stale=True) for k, v in json.load(fh).items() if k in CHECKS and k not in only}
    for k in only:
        t0 = time.monotonic()
        try:
            out[k] = CHECKS[k]()
        except Exception as ex:  # noqa: BLE001
            import traceback
            out[k] = {"ok": False, "error": traceback.format_exc()[-2500:] + (getattr(ex, "stderr", "") or "")[-500:],
                      "seconds": round(time.monotonic() - t0, 1)}
        finalize_result(out[k])
        print(k, out[k].get("ok"), out[k].get("seconds"),
              f"CANH BAO: > {BUDGET_S} s" if out[k].get("slow_warning") else "", flush=True)
    ST.write_json_atomic(OUT + ".json", out)
    ST.write_text_atomic(OUT + ".md", render(out))
    return 0 if all(r.get("ok") for r in out.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
