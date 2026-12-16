"""TASK 21c: dung GT v3 (notes/gt_v3_spec.md + Nhat ky G1-G5) tren lab THAT o che do build gt3. KHONG chay thu vien.

    python scripts/gt_v3_build.py t01:1 t02:1 ... [--runs 2] [--out exports/gt_v3/<machine>]

Moi lan (run): build gt3 -> compose up -> doi khoe -> doc nguon dac quyen (R: router Express / WordPress; S: spec
Grafana trong image + v3_sources.json; F/manifest_a2: ung vien A' cho nginx tinh / phpMyAdmin / Adminer) -> the hien
mau (G1-G3, v3_params.yaml) -> oracle GET tu vi tri attacker (header X-GT-RID, khong xac thuc, khong theo redirect) ->
phan tang CHI bang log phia may chu (app log / log proxy co upstream status / audit CRS / log router Grafana) -> ghi
gt_v3.json + audit.jsonl + dump tho. Domain/ip/service/technology: nhu A' (§1, theo cau tao).
Exposure (§3): luat khoa tren endpoint chinh v3 (route_tag manifest + status); luat chua suy duoc tu du lieu dac quyen ->
gt_v3.json["exposure_status"]["chua_ap_dung_duoc"].
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from v2 import generate as gen  # noqa: E402
from v2.gt import routes as R, build as B, v3, sources as S  # noqa: E402
from reconf.lib import hostenv as HE  # noqa: E402
import gt_oracle  # noqa: E402
import pilot_v2 as PV  # noqa: E402

GT_DIR = os.path.join(ROOT, "range", "catalog", "gt")
EXPRESS = {"juice-shop": "/nodejs/bin/node", "ghost": "node"}
S_APPS = ("prometheus", "traefik", "minio")
F_APPS = ("nginx", "phpmyadmin", "adminer")
HELDOUT_APPS = ("petclinic", "petstore3", "gitea")     # chi t05/t06: nguon S/F rieng o catalog/gt/heldout (hash dev khong doi)
UNDETERMINED_WARN = 0.10                  # §2.3: > 10% trung tinh "khong xac dinh" o mot app -> bao SV


def sh(args, check=True, **kw):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check, **kw)


def _sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


def _rid(*parts):
    return "gt3-" + hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]


# ---------------------------------------------------------------- doc nguon dac quyen
def exec_text(container, argv, env=None):
    e = sum((["-e", f"{k}={v}"] for k, v in (env or {}).items()), [])
    return sh(["docker", "exec", *e, container, *argv]).stdout


def read_file(container, app, path):
    if app in EXPRESS:   # Juice distroless: khong co cat
        return exec_text(container, [EXPRESS[app], "-e", f"process.stdout.write(require('fs').readFileSync('{path}','utf8'))"],
                         {"NODE_OPTIONS": ""})
    return exec_text(container, ["cat", path])


def express_routes(h, host):
    node = EXPRESS[h["app"]]
    probe = exec_text(h["container"], [node, "/gt/express_probe.js", str(h["ports"]["http"]), host],
                      {"NODE_OPTIONS": "", "GT_NO_WATCH": "1"})
    if not probe.strip():
        raise RuntimeError(f"express_probe {h['container']}: khong co ket qua (fail-fast)")
    return json.loads(read_file(h["container"], h["app"], "/gtout/routes.json")), json.loads(probe.strip().splitlines()[-1])


def sql_value(m, h, sec, db, sql):
    if db == "juice_sqlite":
        js = ("const s=require('/juice-shop/node_modules/sqlite3');new s.Database('/juice-shop/data/juiceshop.sqlite',"
              "s.OPEN_READONLY).get(process.argv[1],(e,r)=>{if(e){console.error(String(e));process.exit(2)}"
              "process.stdout.write(r?String(Object.values(r)[0]):'')})")
        out = exec_text(h["container"], [EXPRESS["juice-shop"], "-e", js, sql], {"NODE_OPTIONS": ""})
    else:
        dbc = next(sc["container"] for sc in m["sidecars"] if sc["kind"] == "db" and sc["for"] == h["role"])
        user, name, cli = ("ghost", "ghost", "mysql") if db == "ghost_mysql" else ("wp", "wp", "mariadb")
        out = exec_text(dbc, [cli, f"-u{user}", f"-p{sec[h['role'] + '_db_pw']}", name, "-N", "-B", "-e", sql])
    out = out.strip()
    return out or None


def is_heldout(m):
    return any(h["app"] in HELDOUT_APPS for h in m["hosts"])


def load_params(m=None):
    d = yaml.safe_load(open(os.path.join(GT_DIR, "v3_params.yaml"), encoding="utf-8"))
    if m and is_heldout(m):
        d.update(yaml.safe_load(open(os.path.join(GT_DIR, "heldout", "v3_params.yaml"), encoding="utf-8")))
    return d


def load_sources(m):
    d = json.load(open(os.path.join(GT_DIR, "v3_sources.json"), encoding="utf-8"))
    if is_heldout(m):
        h = json.load(open(os.path.join(GT_DIR, "heldout", "v3_sources.json"), encoding="utf-8"))
        d["apps"] = {**d["apps"], **h["apps"]}
    return d


def check_gitea_installed(h, want_sha):
    """Nguon route Gitea = routers.NormalRoutes() va tham so = du lieu cua gitea_seed.sh -> chi dung khi container THAT chay
    voi INSTALL_LOCK = true va commit dau cua repo1 dung sha trong bang tham so (fail-fast)."""
    ini = exec_text(h["container"], ["cat", "/data/gitea/conf/app.ini"])
    mo = re.search(r"(?m)^INSTALL_LOCK\s*=\s*(\S+)", ini)
    if not mo or mo.group(1).lower() != "true":
        raise RuntimeError("gitea: INSTALL_LOCK khac true -> danh sach route NormalRoutes khong dung (fail-fast)")
    sha = exec_text(h["container"], ["su-exec", "git", "git", "-C", "/data/git/repositories/user2/repo1.git", "rev-parse",
                                     "main"]).strip()
    if sha != want_sha:
        raise RuntimeError(f"gitea: commit mau {sha[:12]} khac bang tham so {str(want_sha)[:12]} (fail-fast)")


def candidates_for_host(m, h, sec, pmap, src_lists, raw):
    """-> list {pattern, path|None, neutral_reason|None, source, ref, port_name}."""
    app, out = h["app"], []
    host = (h["vhosts"][0]["fqdn"] if h["vhosts"] else h["dns"][0]["fqdn"])
    rows = {v3.norm_pattern(r["pattern"]): r for r in (pmap.get(app) or {}).get("rows", [])}
    cache = {}

    def value_of(row):
        k = (row["db"], row["sql"])
        if k not in cache:
            cache[k] = sql_value(m, h, sec, row["db"], row["sql"])
        return cache[k]

    def add(pattern, params, source, ref, port_name="http"):
        key = v3.norm_pattern(pattern)
        row = rows.get(v3.norm_pattern(re.sub(r"/?\{(\w+)\}", lambda mo: "" if any(
            p["name"] == mo.group(1) and p["kind"] == "optional" for p in params) else mo.group(0), pattern)))
        vals = {}
        if row and "const" in row:                           # held-out: du lieu moi trong bo nho app (fixture, G2)
            vals.update(row["const"])
        elif row:
            vals[row["param"]] = value_of(row)
        path, why = v3.instance(pattern, params, vals)
        if row and "const" not in row and path is None and vals.get(row["param"]) is None:
            why = f"seed_value_missing:{row['param']}"
        out.append({"pattern": key, "path": path, "neutral_reason": why, "source": source, "ref": ref,
                    "port_name": port_name, **({"param_ref": row["ref"]} if row else {})})

    if app in EXPRESS:
        dump, probe = express_routes(h, host)
        raw[f"{h['role']}_routes.json"] = dump
        raw[f"{h['role']}_mount_probe.json"] = probe
        for c in v3.express_candidates(dump):
            if c["pattern"] is None:
                out.append({"pattern": None, "path": None, "neutral_reason": "non_literal_route", "source": "R",
                            "ref": "express runtime " + str(c.get("raw")), "port_name": "http"})
                continue
            add(c["pattern"], c.get("params", []), "R", f"express runtime {c['kind']} {c['raw']}")
    elif app == "wordpress":
        d = json.loads(exec_text(h["container"], ["php", "/gt/wp_routes.php"], {"GT_HOST": host}))
        raw[f"{h['role']}_wp_routes.json"] = d
        for c in v3.wp_candidates(d):
            if c["kind"] == "rewrite":
                continue
            if c["pattern"] is None:
                out.append({"pattern": None, "path": None, "neutral_reason": "non_literal_route", "source": "R",
                            "ref": "wp rest " + c["raw"], "port_name": "http"})
                continue
            add(c["pattern"], c.get("params", []), "R", "wp rest " + c["raw"])
        qv = {q["var"]: sql_value(m, h, sec, q["db"], q["sql"]) for q in pmap["wordpress"].get("query_vars", [])}
        raw[f"{h['role']}_wp_query_vars.json"] = qv
        seen = set()
        for rule, query in (d.get("rewrite_rules") or {}).items():
            path, why = v3.wp_rewrite_instance(rule, query, qv)
            key = R.normalize_route(path) if path else None
            if key and key in seen:
                continue
            seen.add(key)
            out.append({"pattern": key, "path": path, "neutral_reason": why, "source": "R",
                        "ref": f"wp rewrite_rules {rule}", "port_name": "http"})
    elif app == "grafana":
        doc = json.loads(read_file(h["container"], app, "/usr/share/grafana/public/openapi3.json"))
        raw[f"{h['role']}_grafana_openapi_sha256"] = _sha(json.dumps(doc, sort_keys=True))
        for it in S.grafana_openapi(doc):
            params = [{"name": n, "kind": "data"} for n in re.findall(r"\{(\w+)\}", it["pattern"])]
            add(it["pattern"], params, "S", "image /usr/share/grafana/" + it["ref"])
        have = {c["pattern"] for c in out}
        for it in src_lists["apps"].get("grafana", []):      # route UI tu ma nguon tag ghim (pkg/api/api.go)
            if v3.norm_pattern(it["pattern"]) in have:
                continue
            params = [{"name": n, "kind": "data"} for n in re.findall(r"\{(\w+)\}", it["pattern"])]
            add(it["pattern"], params, "S", "grafana " + it["ref"] + (" (conditional)" if it.get("conditional") else ""))
    elif app in S_APPS:
        for it in src_lists["apps"][app]:
            params = [{"name": n, "kind": "data"} for n in re.findall(r"\{(\w+)\}", it["pattern"])]
            add(it["pattern"], params, "S", it["ref"], it.get("port") or "http")
    elif app in HELDOUT_APPS:
        if app == "gitea":
            check_gitea_installed(h, pmap["gitea"]["commit_sha"])
        for it in src_lists["apps"][app]:
            params = it.get("params") or [{"name": n, "kind": "data"} for n in re.findall(r"\{(\w+)\}", it["pattern"])]
            add(it["pattern"], params, it["source"], it["ref"])
            out[-1]["pattern"] = out[-1]["pattern"].replace("{tail}", "**")     # duoi duong dan (nhieu doan, pattern_regex)
    return out


def a2_candidates(m, cat):
    """F / manifest_a2 (nginx tinh, phpMyAdmin, Adminer): ung vien A' (privileged_fs giu nguyen; con lai manifest_a2)."""
    out = {}
    for c in R.candidates(m, image_of={a: v.get("image") for a, v in cat["apps"].items()}):
        if c["app"] in F_APPS:
            out.setdefault(c["origin"], []).append({
                "pattern": c["route"], "path": c["path"], "neutral_reason": None,
                "source": "F" if c.get("source") == "privileged_fs" else "manifest_a2", "ref": c["src"]})
    return out


# ---------------------------------------------------------------- §3 exposure
EXPO_NA = {   # luat khoa (exposure_rules.yaml) chua suy duoc tu du lieu dac quyen -> "chua ap dung duoc" (bao SV)
    "metrics_unauth": "§3 khong liet ke luat nay; verify can than phan hoi ('# HELP'/'# TYPE')",
    "version_disclosure#header": "can quy tac header mac dinh theo server/framework o phien ban ghim; chua co du lieu "
                                 "dac quyen da ghim cho tung server (va proxy co giu header hay khong)",
}


def route_tags(m, cat):
    """Tag route_tag cua manifest catalog (tai lieu/ma cua app, da khoa tu P3) theo (origin, route chuan hoa)."""
    out = {}
    for c in R.candidates(m, image_of={a: v.get("image") for a, v in cat["apps"].items()}):
        if c.get("tags"):
            out.setdefault((c["origin"], R.normalize_route(c["route"])), {"tags": set(), "src": c["src"]})
            out[(c["origin"], R.normalize_route(c["route"]))]["tags"].update(c["tags"])
    return out


def exposures(endpoints, tags, logs_of, rules):
    """§3: luat khoa tren endpoint GT CHINH v3. Khop route_tag cua manifest + status verify (status oracle, khong than).
    dir_listing: them dieu kien log app cho thay request di qua serve-index (express); khac -> chua ap dung duoc.
    -> (facts, trang thai)."""
    facts, na = {}, {k: {"reason": v, "skipped": []} for k, v in EXPO_NA.items()}
    na["dir_listing#non_express"] = {"reason": "listing ngoai express (autoindex/Options Indexes) chua co log dac "
                                               "quyen trong ban driver nay", "skipped": []}
    matched = set()
    for (k, route), row in sorted(endpoints.items()):
        t = tags.get((k, R.normalize_route(row["path"]))) or tags.get((k, route))
        if not t:
            continue
        matched.add((k, R.normalize_route(row["path"])))
        url = B.endpoint_url(k, route)
        for tag in sorted(t["tags"]):
            if tag == "metrics_unauth":
                na["metrics_unauth"]["skipped"].append(url)
                continue
            if row.get("oracle_status") not in rules[tag].get("verify", {}).get("status", [200]):
                continue
            ev = {"status": row["oracle_status"], "tag_src": t["src"]}
            if tag == "dir_listing":
                recs = (logs_of(row["origin"]) or {}).get(row["rid"]) or []
                if row["app"] not in EXPRESS:
                    na["dir_listing#non_express"]["skipped"].append(url)
                    continue
                if not any("serveindex" in str(r.get("name") or "").lower() for r in recs):
                    continue
                ev["app_log"] = "serve-index trong chuoi layer"
            val = f"{tag}:{url}"
            facts[val] = {"type": "exposure", "value": val, "source": "gt_v3_exposure",
                          "attributes": {"rule": tag, "rule_id": rules[tag]["id"], "endpoint": url, "evidence": ev}}
    status = {"applied": sorted({f["attributes"]["rule"] for f in facts.values()}),
              "chua_ap_dung_duoc": na,
              "tagged_not_main_v3": sorted(B.endpoint_url(k, r) for (k, r) in tags if (k, r) not in matched)}
    return [facts[k] for k in sorted(facts)], status


# ---------------------------------------------------------------- log phia may chu
TRACE_C = "v2_gt3trace"


def minio_trace_start(m, sec, out_dir):
    """Nhat ky dac ta 11/12 ~20:40: trace HTTP cua chinh MinIO (admin API, khoa root lab). Khong doi cau hinh MinIO."""
    hs = [h for h in m["hosts"] if h["app"] == "minio"]
    if not hs:
        return None
    sl = gt_oracle.slot_of(m)
    tdir = os.path.join(out_dir, "gt3_trace")
    os.makedirs(tdir, exist_ok=True)
    sh(["docker", "rm", "-f", TRACE_C], check=False)
    h = hs[0]
    net = sl.net if h["net"] == "front" else sl.backend
    sh(["docker", "run", "-d", "--name", TRACE_C, "--network", net, "--cap-drop", "NET_RAW", *HE.user_args(),
        "-v", os.path.join(ROOT, "scripts") + ":/w:ro", "-v", tdir + ":/o", gt_oracle.IMAGE, "sleep", "infinity"])
    for hh in hs:
        sh(["docker", "exec", "-d", TRACE_C, "python", "/w/gt_minio_trace.py", hh["ip"], str(hh["ports"]["api"]),
            "rangeadmin", sec[f"{hh['role']}_root_pw"], f"/o/{hh['role']}.jsonl", "/o/STOP", "3600"])
    for _ in range(50):
        if all(os.path.exists(os.path.join(tdir, f"{hh['role']}.jsonl.ready")) for hh in hs):
            return tdir
        time.sleep(0.2)
    raise RuntimeError("minio trace khong san sang (fail-fast)")


def minio_trace_stop(m, tdir):
    if not tdir:
        return {}
    open(os.path.join(tdir, "STOP"), "w").close()
    for h in m["hosts"]:                       # 1 request noi bo de luong trace doc toi STOP
        if h["app"] == "minio":
            sh(["docker", "exec", TRACE_C, "python", "-c", "import sys;sys.path.insert(0,'/w');from labhttp import fetch;"
                f"fetch('http','{h['ip']}',{h['ports']['api']},'/minio/health/live')"], check=False)
    time.sleep(2)
    recs = {}
    for f in os.listdir(tdir):
        if not f.endswith(".jsonl"):
            continue
        for ln in open(os.path.join(tdir, f), encoding="utf-8", errors="replace"):
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            if not isinstance(d, dict):
                continue
            hd = ((d.get("http") or {}).get("request") or {}).get("headers") or {}
            rid = next((v[0] if isinstance(v, list) else v for k, v in hd.items() if k.lower() == "x-gt-rid"), None)
            if rid and rid.startswith("gt3-"):
                recs[rid] = {"funcname": d.get("funcname"), "path": d.get("path"),
                             "status": ((d.get("http") or {}).get("response") or {}).get("statuscode"),
                             "location": (((d.get("http") or {}).get("response") or {}).get("headers") or {}).get("Location")}
    return recs


def proxy_log_text(m, out_dir):
    """access.log cua proxy (bind ./logs/proxy). Linux: Caddy ghi 0600 root -> doc qua container proxy (con chay)."""
    path = os.path.join(out_dir, "logs", "proxy", "access.log")
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except PermissionError:
        return sh(["docker", "exec", m["proxy"]["container"], "cat", "/logs/access.log"]).stdout


def proxy_records(m, out_dir, text=None):
    text = proxy_log_text(m, out_dir) if text is None else text
    recs = {}
    if text is None:
        return recs
    app = m["proxy"]["app"]
    for ln in text.splitlines():
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        if app == "nginx":
            rid, st, up = d.get("gt_rid"), d.get("status"), d.get("upstream_status")
        elif app == "traefik":
            rid, st, up = d.get("request_X-Gt-Rid"), d.get("DownstreamStatus"), d.get("OriginStatus")
        else:
            hd = (d.get("request") or {}).get("headers") or {}
            rid = next((v[0] if isinstance(v, list) else v for k, v in hd.items() if k.lower() == "x-gt-rid"), None)
            st = d.get("status")
            up = st
        if rid and rid.startswith("gt3-"):
            ups = str(up or "").split(",")[-1].strip()
            recs[rid] = {"status": st, "upstream_status": int(ups) if ups.isdigit() else None}
    return recs


def waf_records(m, t0):
    out = {}
    since = datetime.fromtimestamp(t0, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    for sc in m["sidecars"]:
        if sc["kind"] != "waf":
            continue
        r = sh(["docker", "logs", "--since", since, sc["container"]], check=False)
        for ln in (r.stdout + r.stderr).splitlines():
            if '"transaction"' not in ln:
                continue
            try:
                t = json.loads(ln[ln.index("{"):])["transaction"]
            except (ValueError, KeyError):
                continue
            hd = (t.get("request") or {}).get("headers") or {}
            rid = next((v for k, v in hd.items() if k.lower() == "x-gt-rid"), None)
            if rid:
                code = (t.get("response") or {}).get("http_code")
                out[rid] = {"http_code": code, "blocked": code == 403 and bool(t.get("messages"))}
    return out


# ---------------------------------------------------------------- TASK 43: bang chung bo sung (nhat ky dac ta 16/12)
def prom_counters(text):
    """Trang /metrics cua Prometheus -> {(handler, code): so dem} cua prometheus_http_requests_total."""
    out = {}
    for mo in re.finditer(r'(?m)^prometheus_http_requests_total\{([^}]*)\} (\S+)', text or ""):
        lb = dict(re.findall(r'(\w+)="([^"]*)"', mo.group(1)))
        out[(lb["handler"], lb["code"])] = float(mo.group(2))
    return out


def prom_evidence(orc, reqs):
    """Moi request oracle toi Prometheus mo thang nam giua hai lan doc bo dem (tuan tu, cung container). -> (ket qua oracle,
    {rid: {handler: {code: tang}}}); da tru 1 lan doc /metrics cua chinh bo dung. Chi tiet theo HANDLER, khong theo duong dan."""
    if not reqs:
        return {}, {}
    plan = []
    for i, r in enumerate(reqs):
        plan += [dict(r, rid=f"snap{i}", path="/metrics", headers={}), r]
    plan.append(dict(reqs[-1], rid=f"snap{len(reqs)}", path="/metrics", headers={}))
    res = orc.run(plan)
    snaps = []
    for i in range(len(reqs) + 1):
        s = res[f"snap{i}"]
        c = prom_counters(s.get("body_head"))
        if s.get("status") != 200 or s.get("truncated") or not c:
            raise RuntimeError(f"prometheus: khong doc duoc bo dem lan {i} (fail-fast)")
        snaps.append(c)
    ev = {}
    for i, r in enumerate(reqs):
        d = {}
        for k, v in snaps[i + 1].items():
            inc = v - snaps[i].get(k, 0) - (1 if k == ("/metrics", "200") else 0)
            if inc > 0:
                d.setdefault(k[0], {})[k[1]] = int(inc)
        ev[r["rid"]] = d
    return {r["rid"]: res[r["rid"]] for r in reqs}, ev


def decide_prom(cand, delta):
    """Nhan `handler` cua Prometheus = mau route dang ky. Nhan trung mau ung vien -> route khop, trang thai = code."""
    own = {re.sub(r":(\w+)", r"{\1}", h): c for h, c in delta.items()}
    codes = own.get(cand["pattern"])
    if codes and len(codes) == 1:
        code = next(iter(codes))
        return v3._tier(True, int(code), None, f"prometheus counter handler={cand['pattern']} code={code}") \
            + ({"prom_counter": delta},)
    others = sorted(h for h in delta if h != "/metrics")
    if others and not codes:
        return "not_endpoint", f"fallback (prometheus handler {others[0]})", {"prom_counter": delta}
    return "undetermined", "no_server_log (prometheus: bo dem khong tang cho route nay)", {"prom_counter": delta}


def zeek_http(out_dir, ip, port, client_ip, t0=0.0):
    """Zeek http.log (BANG CHUNG MANG, khong phai nhat ky may chu): {uri: [status]} cua request tu client_ip toi ip:port."""
    path, fields, recs = os.path.join(out_dir, "zeek", "logs", "http.log"), None, {}
    if not os.path.exists(path):
        return recs
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            if ln.startswith("#fields"):
                fields = ln.rstrip("\n").split("\t")[1:]
                continue
            if ln.startswith("#") or not fields:
                continue
            r = dict(zip(fields, ln.rstrip("\n").split("\t")))
            if (r.get("id.resp_h"), r.get("id.resp_p"), r.get("id.orig_h"), r.get("method")) != (ip, str(port), client_ip, "GET") \
                    or float(r["ts"]) < t0 or not (r.get("status_code") or "-").isdigit():
                continue
            recs.setdefault(r["uri"], []).append(int(r["status_code"]))
    return recs


def console_evidence(m, out_dir, want, t0, wait_s=30):
    """{role: {uri: [status]}} cho cong console MinIO mo thang, HTTP thuong. Cho Zeek ghi du `want` = {role: so duong dan}."""
    ev = {}
    for h in m["hosts"]:
        if h["app"] != "minio" or h["net"] != "front" or not want.get(h["role"]):
            continue
        end = time.monotonic() + wait_s
        while True:
            ev[h["role"]] = zeek_http(out_dir, h["ip"], h["ports"]["console"], gt_oracle.ORACLE_IP, t0)
            if len(ev[h["role"]]) >= want[h["role"]] or time.monotonic() > end:
                break
            time.sleep(1)
    return ev


def app_log(h, app):
    if app in EXPRESS or app == "wordpress":
        try:
            txt = read_file(h["container"], app, "/gtout/req.jsonl")
        except subprocess.CalledProcessError:
            return {}
        recs = {}
        for ln in txt.splitlines():
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            recs.setdefault(d.get("rid"), []).append(d)
        return recs
    if app in ("phpmyadmin", "adminer", "nginx", "petstore3", "gitea"):   # access log cua Apache / php -S / nginx (docker logs)
        r = sh(["docker", "logs", h["container"]], check=False) if app != "petstore3" else \
            sh(["docker", "exec", h["container"], "sh", "-c", "cat /var/log/*-requests.log"], check=False)   # Jetty NCSA
        recs = {}
        for ln in (r.stdout + r.stderr).splitlines():
            mo = re.search(r'"GET (\S+) HTTP/[\d.]+" (\d{3})', ln) or re.search(r"\[(\d{3})\]: GET (\S+)", ln)
            if mo:
                path, st = (mo.group(1), mo.group(2)) if mo.re.pattern.startswith('"GET') else (mo.group(2), mo.group(1))
                recs.setdefault(path, []).append(int(st))
        return recs
    if app == "grafana":                                     # GF_SERVER_ROUTER_LOGGING=true (cau hinh lab)
        r = sh(["docker", "logs", h["container"]], check=False)
        recs = {}
        for ln in (r.stdout + r.stderr).splitlines():
            mp, ms = re.search(r"\bpath=(\S+)", ln), re.search(r"\bstatus=(\d+)", ln)
            if mp and ms and ("Request Completed" in ln or "logger=context" in ln):
                recs.setdefault(mp.group(1), []).append(int(ms.group(1)))
        return recs
    return {}


def decide(app, origin, cand, rid, applog, prox, waf, prom=None, wire=None):
    """§2.3 -> (tier, ly do, bang chung). prom / wire: bang chung TASK 43 (None = luat cu, GT dev da khoa)."""
    w = waf.get(rid)
    p = prox.get(rid)
    if w and w["blocked"]:
        return "waf_protected", "crs_block", {"waf": w}
    if app in EXPRESS:
        recs = applog.get(rid) or []
        if recs:
            t, why = v3.decide_express(recs)
            return t, why, {"app_log": recs[-3:]}
    elif app == "wordpress":
        recs = applog.get(rid) or []
        if recs:
            t, why = v3.decide_wp(recs[-1])
            return t, why, {"app_log": recs[-1]}
    elif app == "minio" and cand.get("port_name", origin.get("port_name")) == "api" and applog.get(rid):
        t = applog[rid]                                      # trace HTTP cua chinh MinIO: funcname = route khop
        loc = t.get("location")
        t2, why = v3._tier(t.get("funcname") not in (None, "", "<unknown>"), t.get("status") or 0,
                           loc[0] if isinstance(loc, list) else loc, f"minio trace {t.get('funcname')}")
        return t2, why, {"minio_trace": t}
    elif prom is not None and app == "prometheus" and origin["via"] == "direct":
        return decide_prom(cand, prom.get(rid) or {})
    elif wire is not None and app == "minio" and origin["via"] == "direct" and origin["scheme"] == "http" \
            and cand.get("port_name", origin.get("port_name")) == "console" and wire.get(cand["path"]):
        st = wire[cand["path"]][-1]
        t, why = v3._tier(True, st, None, f"zeek http.log {st} ({cand['source']} route list; bang chung mang)", app_log=False)
        return t, why, {"zeek_http_status": st}
    elif origin["via"] == "direct" and app in ("grafana", "phpmyadmin", "adminer", "nginx", "petstore3", "gitea"):
        sts = applog.get(cand["path"]) or applog.get(cand["path"].split("?")[0]) or []
        if sts:                       # access log cua chinh app (khop theo duong dan: moi duong dan 1 lan / origin)
            st = sts[-1]
            t, why = v3._tier(True, st, None, f"{app} access log {cand['path']} ({cand['source']} route list)",
                              app_log=False)
            return t, why, {"app_access_log_status": st}
    if p and p.get("upstream_status") is not None:
        st = p["upstream_status"]
        t, why = v3._tier(True, st, None, f"proxy upstream {st} ({cand['source']} route list)", app_log=False)
        return t, why, {"proxy": p}
    if p and origin["via"] == "proxy-default" and p.get("status") is not None:
        st = int(p["status"])         # trang mac dinh do CHINH proxy phuc vu (khong co upstream)
        t, why = v3._tier(True, st, None, f"proxy default server {st} ({cand['source']} route list)", app_log=False)
        return t, why, {"proxy": p}
    if app == "minio" and origin.get("port_name") == "console":
        return "undetermined", "no_server_log (minio console: server rieng, khong nam trong trace MinIO)", {"proxy": p}
    return "undetermined", "no_server_log" + ("" if origin["via"] != "direct" else " (direct, app khong co log)"), \
        {"proxy": p}


# ---------------------------------------------------------------- mot lan dung GT
def build_once(tid, seed, run_dir, t43=False):
    os.makedirs(run_dir, exist_ok=True)
    res = {"variant": f"{tid}-s{seed}", "started": datetime.now(timezone.utc).isoformat()}
    # thu muc RIENG theo che do/luot (su co 11/12: build/<v> chung da ghi de log tho vong 0)
    out, m, h_logic = gen.build(tid, seed, gt3=True, run_tag="gt3-" + os.path.basename(os.path.normpath(run_dir)))
    sec = json.load(open(os.path.join(out, "secrets.json"), encoding="utf-8"))
    cat = gen.catalog()
    cf = os.path.join(out, "docker-compose.yml")
    t43 = t43 or is_heldout(m)                               # dev: chi khi --t43 (do nhay), GT dev khoa khong doi
    pmap = load_params(m)
    src_lists = load_sources(m)
    raw = {}
    try:
        t0 = time.monotonic()
        tw0 = time.time()
        sh(["docker", "compose", "-f", cf, "up", "-d", "--quiet-pull"])
        sh(["docker", "run", "-d", "--name", "v2_prober", "--cap-drop", "NET_RAW", *HE.user_args(),
            "-v", os.path.join(ROOT, "scripts") + ":/w:ro", "--network", "range_net", "--ip", PV.PROBER_IP,
            "--dns", m["dns"]["ip"], PV.PROBER, "sleep", "infinity"])
        PV.wait_healthy(m, t0)
        res["startup_s"] = round(time.monotonic() - t0, 1)
        time.sleep(20)                                       # Ghost/Juice: router lazy + du lieu moi xong
        orgs = R.origins(m)
        by_role = {h["role"]: h for h in m["hosts"]}
        a2 = a2_candidates(m, cat)
        items = []                                           # (origin, cand)
        for h in m["hosts"]:
            if h["app"] in F_APPS:
                continue
            cands = candidates_for_host(m, h, sec, pmap, src_lists, raw)
            for o in orgs:
                if o["role"] != h["role"]:
                    continue
                for c in cands:
                    pn = c.get("port_name", "http")
                    if h["app"] == "minio" and pn != o["port_name"]:
                        continue
                    items.append((o, c))
        for o in orgs:
            k = R.origin_key(o)
            if o["app"] == "traefik" and o["via"] == "proxy-dashboard":
                for it in src_lists["apps"]["traefik"]:
                    params = [{"name": n, "kind": "data"} for n in re.findall(r"\{(\w+)\}", it["pattern"])]
                    path, why = v3.instance(it["pattern"], params, {})
                    items.append((o, {"pattern": v3.norm_pattern(it["pattern"]), "path": path, "neutral_reason": why,
                                      "source": "S", "ref": it["ref"]}))
            for c in a2.get(k, []):
                items.append((o, c))
        # ---- oracle GET (vi tri attacker, khong xac thuc), moi the hien mot lan / origin
        reqs, rid_of = [], {}
        for o, c in items:
            if c["path"] is None:
                continue
            k = R.origin_key(o)
            rid = _rid(k, c["path"])
            if rid in rid_of:
                continue
            rid_of[rid] = (o, c)
            reqs.append({"rid": rid, "scheme": o["scheme"], "connect": o["host"], "port": o["port"], "path": c["path"],
                         "host": o["host"], "headers": {"X-GT-RID": rid}})
        tdir = minio_trace_start(m, sec, out)
        preqs = [r for r in reqs if t43 and rid_of[r["rid"]][0]["app"] == "prometheus" and rid_of[r["rid"]][0]["via"] == "direct"]
        prids = {r["rid"] for r in preqs}
        to = time.time() - 1
        with gt_oracle.Oracle(out, m) as orc:
            resp = orc.run([r for r in reqs if r["rid"] not in prids])
            presp, pev = prom_evidence(orc, preqs)
            resp = {**resp, **presp}
            res["oracle_requests"] = orc.requests
        time.sleep(3)
        mtrace = minio_trace_stop(m, tdir)
        res["minio_trace_events"] = len(mtrace) if tdir else None
        ptext = proxy_log_text(m, out)
        prox = proxy_records(m, out, ptext)
        waf = waf_records(m, tw0)
        want = {}
        for o, c in rid_of.values():
            if o["app"] == "minio" and o["port_name"] == "console" and o["via"] == "direct" and o["scheme"] == "http":
                want[o["role"]] = want.get(o["role"], 0) + 1
        wire = console_evidence(m, out, want, to) if t43 else {}
        logs = {h["role"]: (mtrace if h["app"] == "minio" else app_log(h, h["app"])) for h in m["hosts"]}
        audit, endpoints, neutral = [], {}, []
        for o, c in items:
            k = R.origin_key(o)
            app = o["app"]
            if c["path"] is None:
                neutral.append({"origin": k, "pattern": c["pattern"], "tier": "neutral_unmapped",
                                "reason": c["neutral_reason"], "source": c["source"], "ref": c["ref"]})
                continue
            rid = _rid(k, c["path"])
            tier, why, ev = decide(app, o, c, rid, logs.get(o["role"], {}), prox, waf,
                                   **({"prom": pev, "wire": wire.get(o["role"], {})} if t43 else {}))
            row = {"origin": k, "app": app, "pattern": c["pattern"], "path": c["path"], "tier": tier, "reason": why,
                   "source": c["source"], "ref": c["ref"], "rid": rid,
                   "oracle_status": (resp.get(rid) or {}).get("status"), "evidence": ev,
                   "oracle_location": (resp.get(rid) or {}).get("location"),   # chi luu (cho quyet dinh SV), khong dung
                   **({"param_ref": c["param_ref"]} if c.get("param_ref") else {})}
            audit.append(row)
            if tier == "main":
                route = R.normalize_route(c["pattern"]) if "{" not in c["pattern"] else c["pattern"]
                endpoints.setdefault((k, route), row)
            elif tier != "not_endpoint":
                neutral.append({kk: row[kk] for kk in ("origin", "pattern", "tier", "reason", "source", "ref")})
        facts = B.infra_facts(m) + B.technology_facts(m, cat)
        for (k, route), row in sorted(endpoints.items()):
            facts.append({"type": "endpoint", "value": B.endpoint_url(k, route), "source": "gt_v3_" + row["source"],
                          "attributes": {"origin": k, "route": route, "sample_path": R.mask_dates(row["path"]),
                                         "app": row["app"], "reason": row["reason"], "ref": row["ref"]}})
        role_of = {R.origin_key(o): o["role"] for o in R.origins(m)}
        exp, exp_status = exposures(endpoints, route_tags(m, cat), lambda k: logs.get(role_of.get(k)),
                                    R.load_exposure_rules())
        facts += exp
        per_app = {}
        for r in audit:
            a = per_app.setdefault(r["app"], {"main": 0, "auth_only": 0, "waf_protected": 0, "not_endpoint": 0,
                                              "undetermined": 0})
            a[r["tier"]] += 1
        for r in neutral:
            if r["tier"] == "neutral_unmapped":
                per_app.setdefault("_unmapped", {}).setdefault(r["source"], 0)
                per_app["_unmapped"][r["source"]] += 1
        warn = {a: round(v["undetermined"] / max(1, sum(v.values())), 3) for a, v in per_app.items()
                if not a.startswith("_") and v["undetermined"] / max(1, sum(v.values())) > UNDETERMINED_WARN}
        gt = {"schema": "range-v2/gt/3", "variant": f"{tid}-s{seed}", "manifest_sha256": h_logic,
              "spec": "notes/gt_v3_spec.md (+ Nhat ky G1-G5)",
              "params_sha256": _sha(open(os.path.join(GT_DIR, "v3_params.yaml"), "rb").read()),
              "sources_sha256": _sha(open(os.path.join(GT_DIR, "v3_sources.json"), "rb").read()),
              **({"heldout_params_sha256": _sha(open(os.path.join(GT_DIR, "heldout", "v3_params.yaml"), "rb").read()),
                  "heldout_sources_sha256": _sha(open(os.path.join(GT_DIR, "heldout", "v3_sources.json"), "rb").read())}
                 if is_heldout(m) else {}),
              **({"evidence_rules": "t43"} if t43 else {}),
              "exposure_status": exp_status,
              "facts": facts, "neutral": sorted(neutral, key=lambda r: (r["origin"], str(r["pattern"]))),
              "counts": {t: sum(1 for f in facts if f["type"] == t) for t in B.FACT_TYPES},
              "tiers_per_app": per_app, "undetermined_over_10pct": warn}
        with open(os.path.join(run_dir, "gt_v3.json"), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(gt, fh, indent=1, sort_keys=True)
        with open(os.path.join(run_dir, "audit.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
            for r in audit:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
        with open(os.path.join(run_dir, "raw_dumps.json"), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(raw, fh, sort_keys=True)
        if ptext is not None:
            with open(os.path.join(run_dir, "proxy_access.log"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(ptext)
        res.update(status="ok", counts=gt["counts"], tiers_per_app=per_app, undetermined_over_10pct=warn,
                   endpoints_main=len(endpoints), neutral=len(neutral))
    except Exception as ex:
        import traceback
        res["status"] = "error"
        res["error"] = traceback.format_exc()[-2000:] + (getattr(ex, "stderr", "") or "")[-800:]
    finally:
        sh(["docker", "rm", "-f", "v2_prober", gt_oracle.NAME, TRACE_C], check=False)
        sh(["docker", "compose", "-f", cf, "down", "-v", "--remove-orphans", "-t", "5"], check=False)
        left = sh(["docker", "ps", "-a", "--filter", "name=v2_", "-q"]).stdout.split()
        res["clean"] = not left
        res["wall_s"] = round(time.monotonic() - t0, 1) if "t0" in locals() else None
    with open(os.path.join(run_dir, "result.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    return res


def stable_key(gt):
    ep = sorted((f["attributes"]["origin"], f["attributes"]["route"]) for f in gt["facts"] if f["type"] == "endpoint")
    ne = sorted((r["origin"], str(r["pattern"]), r["tier"]) for r in gt["neutral"])
    return _sha(json.dumps([ep, ne]))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("variants", nargs="+")
    ap.add_argument("--runs", type=int, default=2)
    ap.add_argument("--t43", action="store_true", help="dev: ap bang chung TASK 43 (chi do nhay, KHONG thay GT khoa)")
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "gt_v3", os.environ.get("RECON_MACHINE_ID", "may-nha")))
    a = ap.parse_args(argv)
    summary = []
    for v in a.variants:
        tid, seed = v.split(":")
        runs = []
        for k in range(1, a.runs + 1):
            r = build_once(tid, int(seed), os.path.join(a.out, f"{tid}-s{seed}", f"run{k}"), t43=a.t43)
            print(json.dumps({kk: r.get(kk) for kk in ("variant", "status", "endpoints_main", "neutral", "wall_s",
                                                         "undetermined_over_10pct", "error")}), flush=True)
            runs.append(r)
            if r["status"] != "ok":
                print("DUNG: loi moi (fail-fast)", flush=True)
                return 2
        keys = [stable_key(json.load(open(os.path.join(a.out, f"{tid}-s{seed}", f"run{k}", "gt_v3.json"),
                                          encoding="utf-8"))) for k in range(1, a.runs + 1)]
        import gt_v3_apply as AP                            # nhat ky A-E -> gt_v3_final.json (offline, cung ham)
        fkeys = [AP.apply_run(os.path.join(a.out, f"{tid}-s{seed}", f"run{k}"), f"{tid}-s{seed}")["final_key"]
                 for k in range(1, a.runs + 1)]
        summary.append({"variant": f"{tid}-s{seed}", "stable": len(set(keys)) == 1 and len(set(fkeys)) == 1,
                        "keys": keys, "final_keys": fkeys})
        print(json.dumps(summary[-1]), flush=True)
    with open(os.path.join(a.out, "summary.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(summary, fh, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
