"""Bo sinh range v2.

    python range/gen/v2/generate.py --template t01 --seed 1 [--no-certs] [--no-et-open] [--out DIR]

-> build/<tXX>-s<N>/ : resolved_manifest.json (moi lua chon), docker-compose.yml, dns/, proxy/, certs/ (lab CA),
   ct/ (gia lap CT log tai ct.passive.lab), seed/ (wp-cli), roe.json, secrets.json (KHONG nam trong manifest),
   logs/ (access log proxy).

Mang: range_net (frontend, internal; attacker + proxy + app truy cap truc tiep) va range_backend (internal;
app sau proxy, WAF, DB) -> app sau proxy KHONG co IP tren mang attacker (t04 = dung MOT IP).

Tinh tat dinh: moi lua chon lay tu random.Random("<tid>:<seed>") theo thu tu template; manifest khong chua
thoi gian/bi mat/khoa -> cung seed => cung sha256(resolved_manifest.json). Chi duoc dung tuy chon da khai bao
trong range/catalog.yaml (kem link tai lieu) -> khong co "nut" ro ri tin hieu.
"""
import argparse, hashlib, ipaddress, json, os, random, secrets, shutil, subprocess, sys
from datetime import datetime, timezone

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
GEN = os.path.dirname(HERE)
RANGE = os.path.dirname(GEN)
ROOT = os.path.dirname(RANGE)
if GEN not in sys.path:
    sys.path.insert(0, GEN)
import compose as v1  # noqa: E402  sensor_services / write_suricata / write_zeek / _COREDNS dung chung v1
if os.path.join(ROOT, "src") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "src"))
from reconf.lib import hostenv as HE  # noqa: E402
from reconf.lib.slot import Slot, slot_of, translate_manifest  # noqa: E402

GENERATOR_VERSION = "range-v2/0.3"
CATALOG = os.path.join(RANGE, "catalog.yaml")
TEMPLATES = os.path.join(RANGE, "templates")
HOSTNAMES = os.path.join(HERE, "hostnames.yaml")
BUILD = os.path.join(ROOT, "build")
PASSIVE_DOMAIN = "passive.lab"
CT_HOST = "ct." + PASSIVE_DOMAIN
CT_PATH = "/api/v1/certs.json"
PDNS_HOST = "pdns." + PASSIVE_DOMAIN
PDNS_PATH = "/api/v1/pdns.json"
# P9 (capability): moi container cua range tru attacker (naabu SYN) va cam bien bo NET_RAW
CAP_DROP_LAB = ("NET_RAW",)
NETWORK_NAME = Slot(0).net               # ten khe 0; khe k: reconf.lib.slot (render_compose doc slot_of(m))
BACKEND_NAME = Slot(0).backend
BACKEND_SUBNET = Slot(0).backend_subnet
MODES = ("full", "ceiling")               # ceiling: tat Suricata; Zeek chi khi can (proxy Caddy / app truc tiep nhieu ten)
OPENSSL_CANDIDATES = ["openssl"] + ([r"C:\msys64\ucrt64\bin\openssl.exe", r"C:\Program Files\Git\usr\bin\openssl.exe"]
                                    if os.name == "nt" else [])
DEFAULT_LISTEN = {False: 80, True: 443}


def load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def catalog():
    return load_yaml(CATALOG)


# ---------------------------------------------------------------- lay mau + kiem tuy chon
def sample(rng, spec):
    if isinstance(spec, dict) and "choice" in spec:
        return rng.choice(list(spec["choice"]))
    if isinstance(spec, dict) and "range" in spec:
        lo, hi = spec["range"]
        return rng.randint(int(lo), int(hi))
    return spec


def check_option(app_id, app, name, spec):
    """Tuy chon phai co trong catalog (kem doc); gia tri phai nam trong values da khai bao (neu co)."""
    opts = app.get("options") or {}
    if name not in opts or "doc" not in opts[name]:
        raise ValueError(f"{app_id}: tuy chon '{name}' khong khai bao trong catalog (kem doc)")
    allowed = opts[name].get("values")
    if allowed is None:
        return
    cand = (spec.get("choice") if isinstance(spec, dict) and "choice" in spec
            else list(range(spec["range"][0], spec["range"][1] + 1)) if isinstance(spec, dict) and "range" in spec
            else [spec])
    if isinstance(allowed, dict):
        bad = [v for v in cand if not allowed["min"] <= v <= allowed["max"]]
    else:
        bad = [v for v in cand if v not in allowed]
    if bad:
        raise ValueError(f"{app_id}.{name}: gia tri {bad} ngoai values catalog {allowed}")


def resolve_options(rng, cat_apps, app_id, opt_specs):
    out = {}
    for name in opt_specs or {}:
        check_option(app_id, cat_apps[app_id], name, opt_specs[name])
        out[name] = sample(rng, opt_specs[name])
    return out


# ---------------------------------------------------------------- mo hinh app (cong tu tuy chon)
def app_ports(app_id, opts):
    fixed = {"wordpress": {"http": 80}, "minio": {"api": 9000, "console": 9001}, "petstore3": {"http": 8080},
             "nginx": {"http": 80}, "ghost": {"http": 2368}, "adminer": {"http": 8080}}
    if app_id in fixed:
        return dict(fixed[app_id])
    opt = {"juice-shop": ("port", 3000), "phpmyadmin": ("alt_port", 80), "grafana": ("http_port", 3000),
           "gitea": ("http_port", 3000), "petclinic": ("server_port", 8080), "prometheus": ("listen_address", 9090)}
    if app_id in opt:
        k, d = opt[app_id]
        return {"http": int(opts.get(k, d))}
    raise ValueError(f"app chua ho tro: {app_id}")


PRIMARY = {"minio": "api"}
NEEDS_DB = {"wordpress": "mariadb", "ghost": "mysql"}     # app -> DB nen (sidecar o range_backend)
NAME_CAT = {"juice-shop": "shop", "wordpress": "blog", "ghost": "news", "phpmyadmin": "dbadmin", "adminer": "dbtool",
            "grafana": "metrics", "prometheus": "prom", "nginx": "www",
            "petclinic": "clinic", "petstore3": "pets", "gitea": "git"}       # 3 app cuoi: chi held-out (heldout_set)
ALT_LISTEN = {"http": 8080, "https": 8443}               # proxy nghe o cong thay the (listen: alt)
TLS_LISTEN = (443, 8443, 9443)
MAX_DRAWS = 500


def dev_set():
    d = catalog()["dev_set"]
    return set(d["apps"]), {k: list(v) for k, v in d["slots"].items()}


def allowed_apps(tpl):
    """Template dev: CHI app DEV (chot chan). Template khai `split: heldout`: them app cua heldout_set (P6)."""
    dev, _ = dev_set()
    if tpl.get("split") == "heldout":
        doc = load_yaml(os.path.join(RANGE, "catalog_heldout.yaml"))     # tach khoi catalog.yaml (hash dev khong doi)
        return dev | set(doc["heldout_set"]["apps"])
    return dev


def _host_app(rng, h, used_apps, slots):
    """App co dinh hoac rut tu 'khe' (nhom app DEV cung vai tro), khong trung app trong cung topology."""
    if "app" in h:
        return h["app"]
    cands = [a for a in slots[h["slot"]] if a not in used_apps]
    if not cands:
        raise ValueError(f"khe {h['slot']} het app khong trung")
    return rng.choice(cands)


def _resolve_once(tpl, seed, draw):
    cat = catalog()
    apps = cat["apps"]
    _, slots = dev_set()
    dev_apps = allowed_apps(tpl)
    words = load_yaml(HOSTNAMES)
    if tpl.get("split") == "heldout":           # ten app held-out: file rieng (khong doi phep rut cua bien the dev)
        extra = load_yaml(os.path.join(HERE, "hostnames_heldout.yaml"))["names"]
        words = {**words, "names": {**words["names"], **extra}}
    if tpl.get("split") == "negative":          # doi chung am: ten co dinh khai trong template (khong rut)
        words = {**words, "names": {**words["names"], **tpl["fixed_names"]}}
    rng = random.Random(f"{tpl['id']}:{seed}" if draw == 0 else f"{tpl['id']}:{seed}:d{draw}")
    domain = tpl["domain"]
    tnet = ipaddress.ip_network(tpl["target_cidr"])
    dnet = ipaddress.ip_network(tpl["network"])
    bnet = ipaddress.ip_network(BACKEND_SUBNET)
    assert tnet.subnet_of(dnet) and not bnet.overlaps(dnet)
    dns_ip = str(tnet.network_address + 53)
    front_pool = [str(tnet.network_address + i) for i in range(20, 250) if i != 53]
    back_pool = [str(bnet.network_address + i) for i in range(20, 250)]
    rng.shuffle(front_pool)
    rng.shuffle(back_pool)
    front_ips, back_ips = iter(front_pool), iter(back_pool)
    used_names = set()

    def pick_name(cat_key):
        if cat_key == "@":
            return domain
        cands = [n for n in words["names"][cat_key] if n not in used_names]
        n = rng.choice(cands)
        used_names.add(n)
        return f"{n}.{domain}"

    px = tpl["proxy"]
    proxy_opts = resolve_options(rng, apps, px["app"], px.get("options"))
    proxy_image = apps[px["app"]]["variants"][px["variant"]]["image"] if px.get("variant") else apps[px["app"]]["image"]
    proxy = {"app": px["app"], "variant": px.get("variant"), "image": proxy_image, "container": "v2_proxy",
             "ip": next(front_ips), "backend_ip": next(back_ips), "options": proxy_opts}

    hosts, records, endpoints, sidecars, certs_planned = [], [], [], [], []
    seed_data, listen_ports, used_apps = {}, set(), set()
    for h in tpl["hosts"]:
        app_id = _host_app(rng, h, used_apps, slots)
        if app_id not in dev_apps:
            raise ValueError(f"{app_id} khong thuoc tap DEV" if tpl.get("split") != "heldout"
                             else f"{app_id} khong thuoc heldout_set")
        used_apps.add(app_id)
        opt_spec = (h.get("options_by_app") or {}).get(app_id, h.get("options"))
        opts = resolve_options(rng, apps, app_id, opt_spec)
        expose = sample(rng, h.get("expose", "proxy"))
        via_proxy = expose == "proxy"
        tls = bool(sample(rng, h.get("tls", False))) if via_proxy else False
        listen_choice = sample(rng, h.get("listen", "default")) if via_proxy else None
        ports = app_ports(app_id, opts)
        host = {"role": h["role"], "app": app_id, "image": apps[app_id]["image"], "version": apps[app_id]["version"],
                "container": f"v2_{h['role']}", "expose": expose, "tls": tls, "tls_fixed": h.get("tls") is True,
                "waf": h.get("waf") if via_proxy else None, "slot": h.get("slot"),
                "options": opts, "ports": ports, "vhosts": [], "dns": [],
                "net": "backend" if via_proxy else "front"}
        host["ip"] = next(back_ips) if via_proxy else next(front_ips)
        links = h.get("links")
        if links:
            host["links"] = links
        if not via_proxy and (links or app_id in NEEDS_DB):
            host["backend_ip"] = next(back_ips)       # app truc tiep can toi DB o backend
        name_groups = h.get("names_by_port") or [{"names": h.get("names", NAME_CAT.get(app_id)),
                                                  "ports": [PRIMARY.get(app_id, "http")]}]
        if via_proxy:
            for g in name_groups:
                fqdn = pick_name(g["names"])
                pn = g["ports"][0]
                scheme = "https" if tls else "http"
                if g.get("listen"):
                    listen = int(g["listen"])
                elif listen_choice == "alt":
                    listen = ALT_LISTEN[scheme]
                elif isinstance(listen_choice, int):
                    listen = listen_choice
                else:
                    listen = DEFAULT_LISTEN[tls]
                if tls and listen not in TLS_LISTEN:
                    listen = ALT_LISTEN["https"]       # TLS chi nghe o cong TLS quy uoc (443/8443/9443)
                v = {"fqdn": fqdn, "port_name": pn, "upstream_port": ports[pn], "listen": listen, "scheme": scheme}
                host["vhosts"].append(v)
                listen_ports.add((listen, tls))
                records.append({"name": fqdn, "ip": proxy["ip"]})
                endpoints.append({"fqdn": fqdn, "port": listen, "scheme": scheme, "via": "proxy", "role": h["role"]})
                if tls:
                    certs_planned.append({"fqdn": fqdn, "sans": [fqdn]})
                    if listen == 443:
                        listen_ports.add((80, False))
                        endpoints.append({"fqdn": fqdn, "port": 80, "scheme": "http", "via": "proxy-redirect",
                                          "role": h["role"]})
        else:
            for g in name_groups:
                fqdn = pick_name(g["names"])
                host["dns"].append({"fqdn": fqdn, "ports": list(g["ports"])})
                records.append({"name": fqdn, "ip": host["ip"]})
                for pn in g["ports"]:
                    endpoints.append({"fqdn": fqdn, "port": ports[pn], "scheme": "http", "via": "direct",
                                      "role": h["role"]})
            host["fqdn"] = host["dns"][0]["fqdn"]
        if host["waf"]:
            sidecars.append({"kind": "waf", "for": h["role"], "image": cat["defenders"]["crs"]["image"],
                             "container": f"v2_waf_{h['role']}", "ip": next(back_ips), "net": "backend", "port": 8080})
        if app_id in NEEDS_DB:
            db = NEEDS_DB[app_id]
            sidecars.append({"kind": "db", "engine": db, "for": h["role"], "image": apps[db]["image"],
                             "container": f"v2_db_{h['role']}", "ip": next(back_ips), "net": "backend",
                             "port": 3306})
        if app_id == "wordpress":
            sidecars.append({"kind": "wp_seed", "for": h["role"], "image": apps["wordpress-cli"]["image"],
                             "container": f"v2_seed_{h['role']}", "ip": next(back_ips), "net": "backend"})
            url_host = host["vhosts"][0] if host["vhosts"] else None
            seed_data[h["role"]] = {"post_count": opts["post_count"], "permalinks": opts["permalinks"],
                                    "site_title": rng.choice(words["titles"]),
                                    "url": (_site_url(url_host["scheme"], url_host["fqdn"], url_host["listen"])
                                            if url_host else _site_url("http", host["fqdn"], ports["http"]))}
        if app_id == "gitea":                              # TASK 43 (bo sung sau pilot): Gitea DA cai dat + du lieu mau co dinh
            url_host = host["vhosts"][0] if host["vhosts"] else None
            seed_data[h["role"]] = {"install_lock": True, "script": "range/gen/v2/gitea_seed.sh",
                                    "script_sha256": _sha(GITEA_SEED), "users": 2, "public_repos": 2,
                                    "private_repos": 1, "issues": 4,
                                    "url": (_site_url(url_host["scheme"], url_host["fqdn"], url_host["listen"])
                                            if url_host else _site_url("http", host["fqdn"], ports["http"]))}
        hosts.append(host)

    if px["app"] == "traefik" and proxy_opts.get("dashboard"):
        endpoints.append({"fqdn": proxy["ip"], "port": 8080, "scheme": "http", "via": "proxy-dashboard", "role": "proxy"})
    if tpl["dns"].get("wildcard") or px["app"] == "nginx":
        endpoints.append({"fqdn": proxy["ip"], "port": 80, "scheme": "http", "via": "proxy-default", "role": "proxy"})
        listen_ports.add((80, False))
    if not listen_ports:
        listen_ports.add((80, False))
    if (8080, False) in listen_ports and px["app"] == "traefik" and proxy_opts.get("dashboard"):
        raise _Redraw("traefik dashboard trung cong 8080")
    lp = {}
    for p, t in listen_ports:
        if lp.get(p, t) != t:
            raise _Redraw(f"cong proxy {p} vua TLS vua khong")
        lp[p] = t
    proxy["listen"] = sorted(lp)
    proxy["tls_listen"] = sorted(p for p, t in lp.items() if t)
    proxy["tls"] = bool(proxy["tls_listen"])

    ct_ip = str(dnet.network_address + 200 * 256 + 10)   # NGOAI target_cidr: khong thuoc pham vi chu dong
    passive = {"ct": {"kind": "ct", "fqdn": CT_HOST, "ip": ct_ip, "path": CT_PATH, "container": "v2_ct"},
               "pdns": {"kind": "pdns", "fqdn": PDNS_HOST, "ip": ct_ip, "path": PDNS_PATH, "container": "v2_ct"}}
    sources = [passive[k] for k in tpl.get("passive_sources", [])]
    uniq = {}
    for e in endpoints:
        uniq.setdefault((e["fqdn"], e["port"]), e)
    manifest = {
        "generator": GENERATOR_VERSION, "template": tpl["id"], "seed": seed, "draw": draw,
        "catalog_sha256": _sha(CATALOG), "template_sha256": _sha(os.path.join(TEMPLATES, tpl["id"] + ".yaml")),
        "domain": domain,
        "network": {"name": NETWORK_NAME, "subnet": str(dnet), "target_cidr": str(tnet), "internal": True,
                    "backend": {"name": BACKEND_NAME, "subnet": BACKEND_SUBNET, "internal": True}},
        "dns": {"ip": dns_ip, "wildcard": bool(tpl["dns"].get("wildcard")),
                "records": sorted(records, key=lambda r: r["name"]),
                "wildcard_target": proxy["ip"] if tpl["dns"].get("wildcard") else None},
        "proxy": proxy, "hosts": hosts, "sidecars": sidecars,
        "tls": {"ca": "Range Lab CA (sinh luc build, openssl)", "certs": certs_planned},
        "passive_sources": sources,
        "seed_data": seed_data,
        "endpoints": sorted(uniq.values(), key=lambda e: (e["fqdn"], e["port"])),
        "roe": {"allow_domains": [domain], "allow_cidrs": [str(tnet)],
                "passive_sources": sorted({s["fqdn"] for s in sources})},
        "sensors": {"suricata": "ET Open (sha256 ghim trong compose.py)", "zeek": "base scripts",
                    "crs": "PL1 chan / PL2 phat hien"},
    }
    if tpl.get("split") == "negative":
        manifest["negative"] = True
    if any(s["kind"] == "pdns" for s in sources):
        manifest["pdns"] = _pdns_dataset(manifest, tpl, seed, front_pool, words)
    return manifest


class _Redraw(Exception):
    pass


def _pdns_dataset(m, tpl, seed, front_pool, words):
    """Tap passive DNS gia lap (nhu du lieu lich su cua dich vu pDNS): mot phan ban ghi that (ten da tung duoc
    phan giai cong khai) + vai ban ghi cu khong con ton tai. RNG rieng -> khong lam lech cac lua chon khac."""
    if tpl.get("split") == "negative":          # doi chung am: pDNS CHI co ten that (khong ban ghi cu)
        return {"records": [{"name": r["name"], "ip": r["ip"], "status": "current"}
                            for r in sorted(m["dns"]["records"], key=lambda r: r["name"])]}
    rng = random.Random(f"{tpl['id']}:{seed}:pdns")
    seen = [r for r in m["dns"]["records"] if rng.random() < 0.7]
    used = {r["name"].split(".")[0] for r in m["dns"]["records"]}
    pool = sorted({n for v in words["names"].values() for n in v} - used)
    live_ips = {r["ip"] for r in m["dns"]["records"]} | {m["proxy"]["ip"], m["dns"]["ip"]}
    stale_ips = [ip for ip in front_pool[-40:] if ip not in live_ips]
    stale = [{"name": f"{n}.{m['domain']}", "ip": stale_ips[i]} for i, n in enumerate(rng.sample(pool, 2))]
    return {"records": sorted([{"name": r["name"], "ip": r["ip"], "status": "current"} for r in seen] +
                              [{**s, "status": "historic"} for s in stale], key=lambda r: r["name"])}


def position_vector(m):
    """Vector vi tri: (app, cong, scheme, sau_proxy) cua moi origin + vai tro (khong gom ten/IP ngau nhien)."""
    roles = {h["role"]: h for h in m["hosts"]}
    out = set()
    for e in m["endpoints"]:
        if e["via"] in ("proxy", "direct"):
            out.add((e["role"], roles[e["role"]]["app"], e["port"], e["scheme"], e["via"] == "proxy"))
    return frozenset(out)


def jaccard_tuples(m):
    return {t[1:] for t in position_vector(m)}


def ev7(m):
    s = summary(m)
    fixed_tls = any(h["tls_fixed"] and h["tls"] for h in m["hosts"])
    return s["apps"] >= 4 and s["hosts_vhosts"] >= 5 and len(s["nonstandard_ports"]) >= 2 and fixed_tls


_CACHE = {}


def resolve(template_id, seed):
    """Lan rut dau tien (draw=0,1,..) dat EV7, hop le va co vector vi tri KHAC moi seed nho hon cua cung topology."""
    key = (template_id, seed, _sha(CATALOG), _sha(os.path.join(TEMPLATES, template_id + ".yaml")))
    if key in _CACHE:
        return json.loads(json.dumps(_CACHE[key]))
    tpl = load_yaml(os.path.join(TEMPLATES, template_id + ".yaml"))
    prev = {position_vector(resolve(template_id, s)) for s in range(1, seed)}
    for draw in range(MAX_DRAWS):
        try:
            m = _resolve_once(tpl, seed, draw)
        except _Redraw:
            continue
        if (ev7(m) or m.get("negative")) and position_vector(m) not in prev:   # doi chung am: 1 host, mien EV7
            _CACHE[key] = m
            return json.loads(json.dumps(m))
    raise ValueError(f"{template_id} s{seed}: khong tim duoc bien the hop le sau {MAX_DRAWS} lan rut")


def _site_url(scheme, fqdn, port):
    return f"{scheme}://{fqdn}" + ("" if port == {"http": 80, "https": 443}[scheme] else f":{port}")


def _sha(path):
    """sha256 cua NOI DUNG LF (CRLF -> LF): hash catalog/template/manifest KHONG phu thuoc core.autocrlf (Windows CRLF
    vs VM LF cho ra cung gia tri) - cung quy tac voi resources.sha256_lf."""
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


def manifest_bytes(m):
    return (json.dumps(m, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def manifest_hash(m):
    return hashlib.sha256(manifest_bytes(m)).hexdigest()


def summary(m):
    """So app (khong tinh DB nen), so host/vhost (ten DNS), cong khong chuan, host TLS."""
    names = {r["name"] for r in m["dns"]["records"]}
    nonstd = sorted({e["port"] for e in m["endpoints"] if e["port"] not in (80, 443)})
    return {"apps": len(m["hosts"]), "app_list": [h["app"] for h in m["hosts"]], "hosts_vhosts": len(names),
            "nonstandard_ports": nonstd, "tls_hosts": sorted(c["fqdn"] for c in m["tls"]["certs"]),
            "front_ips": sorted({m["proxy"]["ip"]} | {h["ip"] for h in m["hosts"] if h["net"] == "front"})}


# ---------------------------------------------------------------- render file cau hinh
def _w(path, text, mode="w"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode, encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _upstream(m, host, vh):
    waf = next((s for s in m["sidecars"] if s["kind"] == "waf" and s["for"] == host["role"]), None)
    return (waf["container"], waf["port"]) if waf else (host["container"], vh["upstream_port"])


def proxy_routes(m):
    for host in m["hosts"]:
        for vh in host["vhosts"]:
            name, port = _upstream(m, host, vh)
            yield host, vh, f"http://{name}:{port}"


def _ep_name(port):
    return {80: "web", 443: "websecure"}.get(port, f"p{port}")


def render_traefik(m, out, gt3=False):
    routers, services, certs = {}, {}, []
    for i, (host, vh, url) in enumerate(proxy_routes(m)):
        rule = f"Host(`{vh['fqdn']}`)"
        services[f"s{i}"] = {"loadBalancer": {"servers": [{"url": url}], "passHostHeader": True}}
        r = {"rule": rule, "entryPoints": [_ep_name(vh["listen"])], "service": f"s{i}"}
        if host["tls"]:
            r["tls"] = {}
            certs.append({"certFile": f"/certs/{vh['fqdn']}.crt", "keyFile": f"/certs/{vh['fqdn']}.key"})
            if vh["listen"] == 443:
                routers[f"r{i}_redirect"] = {"rule": rule, "entryPoints": ["web"], "service": f"s{i}",
                                             "middlewares": ["to_https"]}
        routers[f"r{i}"] = r
    dyn = {"http": {"routers": routers, "services": services,
                    "middlewares": {"to_https": {"redirectScheme": {"scheme": "https", "permanent": True}}}}}
    if certs:
        dyn["tls"] = {"certificates": certs}
    _w(os.path.join(out, "proxy", "dynamic.yml"), yaml.safe_dump(dyn, sort_keys=True))
    args = ["--providers.file.filename=/etc/traefik/dynamic.yml", "--global.checknewversion=false",
            "--global.sendanonymoususage=false", "--log.level=INFO",
            "--accesslog=true", "--accesslog.format=json", "--accesslog.filepath=/logs/access.log",
            "--accesslog.addinternals=true"]  # ghi ca request toi api@internal (dashboard :8080) - can cho do chi phi + Q6
    if gt3:                                   # GT v3 (G5): giu header id request oracle trong access log - CHI ghi log
        args.append("--accesslog.fields.headers.names.X-Gt-Rid=keep")
    for p in m["proxy"]["listen"]:
        args.append(f"--entrypoints.{_ep_name(p)}.address=:{p}")
    if m["proxy"]["options"].get("dashboard"):
        args += ["--api.dashboard=true", "--api.insecure=true"]
    return {"command": args, "volumes": ["./proxy/dynamic.yml:/etc/traefik/dynamic.yml:ro", "./certs:/certs:ro",
                                         "./logs/proxy:/logs"]}


NGINX_LOG = ("log_format range_json escape=json '{\"time\":\"$time_iso8601\",\"client\":\"$remote_addr\","
             "\"host\":\"$host\",\"port\":\"$server_port\",\"scheme\":\"$scheme\",\"method\":\"$request_method\","
             "\"uri\":\"$request_uri\",\"status\":$status}';\naccess_log /logs/access.log range_json;")
# GT v3 (G5, chi che do build gt3): them upstream (status + dia chi) va id request oracle - CHI ghi log
NGINX_LOG_GT3 = NGINX_LOG.replace('"status":$status}', '"status":$status,"upstream_status":"$upstream_status",'
                                  '"upstream_addr":"$upstream_addr","gt_rid":"$http_x_gt_rid"}')


def render_nginx_proxy(m, out, gt3=False):
    tokens = m["proxy"]["options"].get("server_tokens", "on")
    lines = [f"server_tokens {tokens};", NGINX_LOG_GT3 if gt3 else NGINX_LOG, "",
             "server {", "    listen 80 default_server;", "    server_name _;",
             "    root /usr/share/nginx/html;", "}"]
    if m.get("negative"):                       # doi chung am: Host la / theo IP -> CUNG noi dung voi ten duy nhat
        (_, _, up), = list(proxy_routes(m))
        lines = lines[:-2] + ["    location / {", f"        proxy_pass {up};", "        proxy_set_header Host $host;",
                              "    }", "}"]
    loc = ["    location / {", "        proxy_pass {up};", "        proxy_set_header Host $host;",
           "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
           "        proxy_set_header X-Forwarded-Proto $scheme;",
           "        proxy_set_header X-Forwarded-Host $host;", "    }"]
    for host, vh, url in proxy_routes(m):
        body = [x.replace("{up}", url) for x in loc]
        if host["tls"]:
            if vh["listen"] == 443:
                lines += ["", "server {", "    listen 80;", f"    server_name {vh['fqdn']};",
                          "    return 301 https://$host$request_uri;", "}"]
            lines += ["", "server {", f"    listen {vh['listen']} ssl;", f"    server_name {vh['fqdn']};",
                      f"    ssl_certificate /certs/{vh['fqdn']}.crt;",
                      f"    ssl_certificate_key /certs/{vh['fqdn']}.key;"] + body + ["}"]
        else:
            lines += ["", "server {", f"    listen {vh['listen']};", f"    server_name {vh['fqdn']};"] + body + ["}"]
    _w(os.path.join(out, "proxy", "default.conf"), "\n".join(lines) + "\n")
    return {"volumes": ["./proxy/default.conf:/etc/nginx/conf.d/default.conf:ro", "./certs:/certs:ro",
                        "./logs/proxy:/logs"]}


def render_caddy(m, out):
    rl = m["proxy"]["options"].get("rate_limit")
    g = ["{", "    admin off", "    auto_https disable_certs", "    skip_install_trust"]
    if rl:
        g.append("    order rate_limit before basic_auth")
    g.append("}")
    blocks = []
    for host, vh, url in proxy_routes(m):
        site = _site_url(vh["scheme"], vh["fqdn"], vh["listen"])
        b = [f"{site} {{", "    log {", "        output file /logs/access.log", "        format json", "    }"]
        if host["tls"]:
            b.append(f"    tls /certs/{vh['fqdn']}.crt /certs/{vh['fqdn']}.key")
        if rl:
            b += ["    rate_limit {", "        zone per_client {", "            key {remote_host}",
                  f"            events {int(rl)}", "            window 1m", "        }", "    }"]
        b += [f"    reverse_proxy {url[len('http://'):]}", "}"]
        blocks.append("\n".join(b))
    _w(os.path.join(out, "proxy", "Caddyfile"), "\n".join(g) + "\n\n" + "\n\n".join(blocks) + "\n")
    return {"volumes": ["./proxy/Caddyfile:/etc/caddy/Caddyfile:ro", "./certs:/certs:ro", "./logs/proxy:/logs"]}


def render_dns(m, out):
    d = m["domain"]
    zone = [f"$ORIGIN {d}.", "$TTL 60", f"@ IN SOA ns.{d}. admin.{d}. (1 7200 3600 1209600 60)", f"@ IN NS ns.{d}.",
            f"ns IN A {m['dns']['ip']}"]
    for r in m["dns"]["records"]:
        label = "@" if r["name"] == d else r["name"][:-len(d) - 1]
        zone.append(f"{label} IN A {r['ip']}")
    if m["dns"]["wildcard"]:
        zone.append(f"* IN A {m['dns']['wildcard_target']}")
    _w(os.path.join(out, "dns", d + ".zone"), "\n".join(zone) + "\n")
    blocks = [f"{d}:53 {{\n    file /etc/coredns/{d}.zone\n    errors\n    log\n}}"]
    if m["passive_sources"]:
        p = PASSIVE_DOMAIN
        pz = [f"$ORIGIN {p}.", "$TTL 60", f"@ IN SOA ns.{p}. admin.{p}. (1 7200 3600 1209600 60)", f"@ IN NS ns.{p}.",
              f"ns IN A {m['dns']['ip']}"]
        for s in m["passive_sources"]:
            pz.append(f"{s['fqdn'][:-len(p) - 1]} IN A {s['ip']}")
        _w(os.path.join(out, "dns", p + ".zone"), "\n".join(pz) + "\n")
        blocks.append(f"{p}:53 {{\n    file /etc/coredns/{p}.zone\n    errors\n    log\n}}")
    _w(os.path.join(out, "dns", "Corefile"), "\n".join(blocks) + "\n")


NEG_404 = "<!doctype html><html><head><title>404</title></head><body></body></html>"


def render_static(m, out, host):
    names = [v["fqdn"] for v in host["vhosts"]] or [host.get("fqdn")]
    title = names[0]
    _w(os.path.join(out, "www", host["role"], "index.html"),
       f"<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1></body></html>\n")
    conf = [f"server_tokens {host['options'].get('server_tokens', 'on')};", "server {", "    listen 80 default_server;",
            "    root /usr/share/nginx/html;", "}"]
    if m.get("negative"):                       # doi chung am: CHI '/' (khong /index.html), moi duong dan khac 404 cung than
        conf = conf[:-1] + ["    location = / { try_files /index.html =404; }",
                            "    location / { default_type text/html; return 404 '" + NEG_404 + "'; }", "}"]
    _w(os.path.join(out, "www", f"{host['role']}.conf"), "\n".join(conf) + "\n")


# ngay seed CO DINH (khai bao, khong doi): bai/trang WordPress -> route theo ngay bat bien theo dong ho
WP_SEED_POST_DATE = "2025-01-15 10:00:00"

WP_SEED = """#!/bin/sh
# Seed WordPress bang wp-cli (chay 1 lan trong mang lab internal; khong tai gi tu Internet).
set -e
cd /var/www/html
n=0
until [ -f wp-config.php ]; do n=$((n+1)); [ $n -gt 120 ] && { echo "no wp-config"; exit 1; }; sleep 2; done
until wp core is-installed >/dev/null 2>&1 || wp core install --url="$SEED_URL" --title="$SEED_TITLE" \\
      --admin_user="$SEED_ADMIN" --admin_password="$SEED_ADMIN_PW" --admin_email="admin@$SEED_DOMAIN" --skip-email; do
  n=$((n+1)); [ $n -gt 120 ] && { echo "install failed"; exit 1; }; sleep 3
done
if [ "$SEED_PERMALINKS" = "plain" ]; then wp rewrite structure ''; else wp rewrite structure "$SEED_PERMALINKS"; fi
have=$(wp post list --post_type=post --format=count)
if [ "$have" -lt "$SEED_POSTS" ]; then wp post generate --count=$((SEED_POSTS - have)) --post_date="$SEED_POST_DATE"; fi
# ngay CO DINH cho moi bai/trang (ke ca 'Hello world!' / 'Sample Page' tao luc cai): route theo ngay (/YYYY/MM/...,
# luu tru thang) KHONG phu thuoc dong ho luc dung lab
for id in $(wp post list --post_type=post,page --post_status=any --format=ids); do
  wp post update "$id" --post_date="$SEED_POST_DATE" --post_date_gmt="$SEED_POST_DATE" >/dev/null
done
wp option update blog_public 0
echo SEED_OK
"""


def _nets(m, which, ip, extra_backend_ip=None):
    sl = slot_of(m)
    if which == "backend":
        return {sl.backend: {"ipv4_address": ip}}
    n = {sl.net: {"ipv4_address": ip}}
    if extra_backend_ip:
        n[sl.backend] = {"ipv4_address": extra_backend_ip}
    return n


def needs_zeek(m):
    """Zeek can cho do phu Q6 khi: proxy Caddy (log khong co cong listener) hoac app truc tiep nhieu ten/cong
    (khong quy duoc origin tu log app) -- xem pilot_v2.collect_records."""
    return m["proxy"]["app"] == "caddy" or any(h["net"] == "front" and len(h["dns"]) != 1 for h in m["hosts"])


def sensors_for(m, mode="full"):
    if mode not in MODES:
        raise ValueError(f"mode {mode} khong thuoc {MODES}")
    return {"suricata": mode == "full", "zeek": mode == "full" or needs_zeek(m)}


GITEA_SEED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gitea_seed.sh")
GT3_RUNTIME = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gt", "runtime")
GT3_FILES = ("express_preload.js", "express_probe.js", "wp_routes.php", "gt_wp_log.php")


def _gt3_attach(s, app, out):
    """CHE DO DUNG GT v3 (notes/gt_v3_spec.md §2.1 R, §2.3) - KHONG dung cho lab chay thu vien: gan bo doc router /
    log request co dac quyen vao container app. Chi ghi log + doc, khong doi dinh tuyen."""
    d = os.path.join(out, "gt3")
    os.makedirs(d, exist_ok=True)
    for f in GT3_FILES:
        shutil.copyfile(os.path.join(GT3_RUNTIME, f), os.path.join(d, f))
    s.setdefault("volumes", []).append("./gt3:/gt:ro")
    s["tmpfs"] = ["/gtout:mode=1777"]
    env = s.setdefault("environment", {})
    env["GT_OUT"] = "/gtout"
    if app == "juice-shop":
        s["entrypoint"] = ["/nodejs/bin/node", "-r", "/gt/express_preload.js"]
        s["command"] = ["/juice-shop/build/app.js"]
    elif app == "ghost":
        env["NODE_OPTIONS"] = "--require /gt/express_preload.js"
    elif app == "wordpress":
        s["volumes"].append("./gt3/gt_wp_log.php:/var/www/html/wp-content/mu-plugins/gt_wp_log.php:ro")


GT3_APPS = ("juice-shop", "ghost", "wordpress")


def render_compose(m, out, sec, et_open, mode="full", gt3=False):
    cat = catalog()
    sl = slot_of(m)
    dns_ip = m["dns"]["ip"]
    svcs = {"dns": {"image": v1._COREDNS, "container_name": sl.c("dns"), "command": ["-conf", "/etc/coredns/Corefile"],
                    "volumes": ["./dns:/etc/coredns:ro"], "networks": {sl.net: {"ipv4_address": dns_ip}},
                    "cap_drop": list(CAP_DROP_LAB)}}
    svcs.update(v1.sensor_services(m["network"]["target_cidr"], et_open, names=(sl.ids, sl.zeek),
                                   **sensors_for(m, mode)))

    def base(name, image, net, ip, extra_backend_ip=None):
        # core=1: tat core dump qua pipe cua WSL (moi lan Juice crash ghi ~3 GB vao %LOCALAPPDATA%\Temp\wsl-crashes
        # tren C:; da thu: mac dinh -> co dump, --ulimit core=1 -> khong)
        # P9: muc tieu/proxy/sidecar/nguon thu dong KHONG can socket tho -> bo NET_RAW (mac dinh Docker)
        s = {"image": image, "container_name": name, "restart": "no", "networks": _nets(m, net, ip, extra_backend_ip),
             "ulimits": {"core": 1}, "cap_drop": list(CAP_DROP_LAB)}
        if net == "front":
            s["dns"] = [dns_ip]
        return s

    vols = {}
    p = m["proxy"]
    psvc = base(p["container"], p["image"], "front", p["ip"], p["backend_ip"])
    psvc.update(render_nginx_proxy(m, out, gt3=gt3) if p["app"] == "nginx" else
                render_traefik(m, out, gt3=gt3) if p["app"] == "traefik" else render_caddy(m, out))
    os.makedirs(os.path.join(out, "logs", "proxy"), exist_ok=True)
    svcs[p["container"]] = psvc
    for h in m["hosts"]:
        s = base(h["container"], h["image"], h["net"], h["ip"], h.get("backend_ip"))
        o, app = h["options"], h["app"]
        dep = cat["apps"].get(app, {}).get("deploy", {})
        if dep.get("mem_limit"):
            s["mem_limit"] = dep["mem_limit"]          # tham so trien khai tu catalog (khong vao manifest/GT)
        vh0 = h["vhosts"][0] if h["vhosts"] else None
        env = {}
        if app == "juice-shop":
            env["PORT"] = str(h["ports"]["http"])
            # luoi an toan: tu khoi dong lai thay vi de range chet giua run; NHUNG run co restart = KHONG HOP LE (M4),
            # p4_run danh dau status=invalid_m4 va dung lo (fail-fast). Gioi han bo nho: catalog apps.juice-shop.deploy.
            s["restart"] = "on-failure"
        elif app == "wordpress":
            db = sl.c(f"db_{h['role']}")
            env.update({"WORDPRESS_DB_HOST": db, "WORDPRESS_DB_USER": "wp", "WORDPRESS_DB_NAME": "wp",
                        "WORDPRESS_DB_PASSWORD": sec[f"{h['role']}_db_pw"]})
            if h["tls"]:
                # TLS ket thuc o proxy; bao WordPress la HTTPS de tranh vong redirect canonical
                env["WORDPRESS_CONFIG_EXTRA"] = "$$_SERVER['HTTPS'] = 'on';"
            vols[f"wp_{h['role']}"] = {}
            s["volumes"] = [f"wp_{h['role']}:/var/www/html"]
            s["depends_on"] = [db]
        elif app == "phpmyadmin":
            env["APACHE_PORT"] = str(h["ports"]["http"])
            link = (h.get("links") or {}).get("db")
            env.update({"PMA_HOST": sl.c(f"db_{link}")} if link else {"PMA_ARBITRARY": "1"})
        elif app == "adminer":
            link = (h.get("links") or {}).get("db")
            if link:
                env["ADMINER_DEFAULT_SERVER"] = sl.c(f"db_{link}")
        elif app == "grafana":
            env.update({"GF_SERVER_HTTP_PORT": str(h["ports"]["http"]),
                        "GF_AUTH_ANONYMOUS_ENABLED": str(bool(o.get("anonymous_viewer", False))).lower(),
                        "GF_SECURITY_ADMIN_PASSWORD": sec[f"{h['role']}_admin_pw"],
                        "GF_SERVER_ROUTER_LOGGING": "true",
                        "GF_ANALYTICS_REPORTING_ENABLED": "false", "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
                        "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false", "GF_NEWS_NEWS_FEED_ENABLED": "false"})
            if vh0:
                env["GF_SERVER_ROOT_URL"] = _site_url(vh0["scheme"], vh0["fqdn"], vh0["listen"]) + "/"
        elif app == "minio":
            env.update({"MINIO_ROOT_USER": "rangeadmin", "MINIO_ROOT_PASSWORD": sec[f"{h['role']}_root_pw"],
                        "MINIO_BROWSER": "on" if o.get("console", True) else "off"})
            s["command"] = ["server", "/data", "--address", ":9000", "--console-address", ":9001"]
        elif app == "ghost":
            url = (_site_url(vh0["scheme"], vh0["fqdn"], vh0["listen"]) if vh0
                   else _site_url("http", h["fqdn"], h["ports"]["http"]))
            env.update({"NODE_ENV": "production", "url": url, "database__client": "mysql",
                        "database__connection__host": sl.c(f"db_{h['role']}"), "database__connection__user": "ghost",
                        "database__connection__password": sec[f"{h['role']}_db_pw"],
                        "database__connection__database": "ghost"})
            # Ghost thoat (exit 2) neu MySQL chua mo TCP -> cho healthcheck cua MySQL (Q5, lan thu 1 that bai do thu tu)
            s["depends_on"] = {sl.c(f"db_{h['role']}"): {"condition": "service_healthy"}}
        elif app == "prometheus":
            s["command"] = ["--config.file=/etc/prometheus/prometheus.yml", "--storage.tsdb.path=/prometheus",
                            f"--web.listen-address=:{h['ports']['http']}"]
        elif app == "nginx":
            render_static(m, out, h)
            s["volumes"] = [f"./www/{h['role']}:/usr/share/nginx/html:ro",
                            f"./www/{h['role']}.conf:/etc/nginx/conf.d/default.conf:ro"]
        elif app == "gitea":
            env.update({"GITEA__server__HTTP_PORT": str(h["ports"]["http"]),
                        "GITEA__api__ENABLE_SWAGGER": str(bool(o.get("api_swagger", True))).lower(),
                        "GITEA__security__INSTALL_LOCK": "true",
                        "GITEA__server__ROOT_URL": m["seed_data"][h["role"]]["url"] + "/",
                        "RANGE_SEED_PW": sec[f"{h['role']}_admin_pw"]})
            with open(GITEA_SEED, encoding="utf-8") as fh:
                _w(os.path.join(out, "seed", f"{h['role']}_gitea.sh"), fh.read())
            s["volumes"] = [f"./seed/{h['role']}_gitea.sh:/range-seed.sh:ro"]
            s["command"] = ["/bin/bash", "/range-seed.sh"]
            if gt3:                                        # CHI ghi log (nhu G5): access log cua chinh Gitea ra console
                env["GITEA__log__logger_0x2E_access_0x2E_MODE"] = "console"
        elif app == "petclinic":
            env["SERVER_PORT"] = str(h["ports"]["http"])
            if "actuator_exposure" in o:
                env["MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE"] = o["actuator_exposure"]
        if env:
            s["environment"] = env
        if gt3 and app in GT3_APPS:
            _gt3_attach(s, app, out)
        s["expose"] = sorted(str(v) for v in h["ports"].values())
        svcs[h["container"]] = s
    for sc in m["sidecars"]:
        host = next(h for h in m["hosts"] if h["role"] == sc["for"])
        s = base(sc["container"], sc["image"], sc["net"], sc["ip"])
        if sc["kind"] == "waf":
            vh = host["vhosts"][0]
            s["environment"] = {"BACKEND": f"http://{host['container']}:{vh['upstream_port']}", "PORT": "8080",
                                "BLOCKING_PARANOIA": "1", "DETECTION_PARANOIA": "2", "ANOMALY_INBOUND": "5",
                                "SERVER_NAME": vh["fqdn"],
                                "NGINX_X_FORWARDED_PROTO": "https" if host["tls"] else "http"}
            s["depends_on"] = [host["container"]]
        elif sc["kind"] == "db" and sc["engine"] == "mysql":
            s["environment"] = {"MYSQL_RANDOM_ROOT_PASSWORD": "1", "MYSQL_DATABASE": "ghost", "MYSQL_USER": "ghost",
                                "MYSQL_PASSWORD": sec[f"{host['role']}_db_pw"]}
            # TCP 127.0.0.1 chi mo sau khi entrypoint khoi tao xong (server tam chay skip-networking)
            s["healthcheck"] = {"test": ["CMD-SHELL", "mysqladmin ping -h 127.0.0.1 --silent"],
                                "interval": "3s", "timeout": "3s", "retries": 60, "start_period": "5s"}
        elif sc["kind"] == "db":
            s["environment"] = {"MARIADB_RANDOM_ROOT_PASSWORD": "1", "MARIADB_DATABASE": "wp", "MARIADB_USER": "wp",
                                "MARIADB_PASSWORD": sec[f"{host['role']}_db_pw"]}
        elif sc["kind"] == "wp_seed":
            sd = m["seed_data"][host["role"]]
            _w(os.path.join(out, "seed", f"{host['role']}.sh"), WP_SEED)
            s.update({"user": "33:33", "depends_on": [host["container"]],
                      "volumes": [f"wp_{host['role']}:/var/www/html", f"./seed/{host['role']}.sh:/seed.sh:ro"],
                      "entrypoint": ["sh", "/seed.sh"],
                      "environment": {"WORDPRESS_DB_HOST": sl.c(f"db_{host['role']}"), "WORDPRESS_DB_USER": "wp",
                                      "WORDPRESS_DB_NAME": "wp", "WORDPRESS_DB_PASSWORD": sec[f"{host['role']}_db_pw"],
                                      "SEED_URL": sd["url"], "SEED_TITLE": sd["site_title"], "SEED_DOMAIN": m["domain"],
                                      "SEED_ADMIN": "siteadmin", "SEED_ADMIN_PW": sec[f"{host['role']}_admin_pw"],
                                      "SEED_PERMALINKS": sd["permalinks"], "SEED_POSTS": str(sd["post_count"]),
                                      "SEED_POST_DATE": WP_SEED_POST_DATE}})
        svcs[sc["container"]] = s
    for src in {s["container"]: s for s in m["passive_sources"]}.values():
        s = base(src["container"], cat["apps"]["nginx"]["image"], "front", src["ip"])
        s["volumes"] = ["./ct/www:/usr/share/nginx/html:ro"]
        svcs[src["container"]] = s
    # proxy (nginx phan giai upstream luc khoi dong -> thoat neu container chua co) cho moi upstream da khoi dong;
    # Ghost lai cho MySQL healthy -> proxy cho theo bac cau
    ups = sorted({h["container"] for h in m["hosts"] if h["expose"] == "proxy"} |
                 {sc["container"] for sc in m["sidecars"] if sc["kind"] == "waf"})
    if ups:
        psvc["depends_on"] = ups
    proj = f"range-v2-{m['template']}-s{m['seed']}" + (f"-k{sl.k}" if sl.k else "")
    doc = {"name": proj, "services": svcs,
           "networks": {sl.net: {"name": sl.net, "driver": "bridge", "internal": True,
                                 "ipam": {"config": [{"subnet": m["network"]["subnet"]}]}},
                        sl.backend: {"name": sl.backend, "driver": "bridge", "internal": True,
                                     "ipam": {"config": [{"subnet": m["network"]["backend"]["subnet"]}]}}}}
    if vols:
        doc["volumes"] = vols
    _w(os.path.join(out, "docker-compose.yml"), yaml.safe_dump(doc, sort_keys=False, default_flow_style=False))


# ---------------------------------------------------------------- lab CA + chung chi + CT log
def openssl_bin():
    for c in OPENSSL_CANDIDATES:
        path = shutil.which(c) or (c if os.path.isfile(c) else None)
        if path:
            return path
    raise SystemExit("khong tim thay openssl")


def _ossl(*args, cwd):
    subprocess.run([openssl_bin(), *args], cwd=cwd, check=True, capture_output=True)


def make_certs(m, out):
    """Lab CA + cert cho moi host TLS (SAN). Tra ve cac muc CT (ten SAN, ngay cap) tu cert THAT da sinh."""
    cdir = os.path.join(out, "certs")
    os.makedirs(cdir, exist_ok=True)
    _ossl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
          "-keyout", "ca.key", "-out", "ca.crt", "-days", "825", "-subj", "/O=Range Lab/CN=Range Lab CA",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=cdir)
    entries = []
    for i, c in enumerate(m["tls"]["certs"], 1):
        f = c["fqdn"]
        _w(os.path.join(cdir, f + ".ext"), "subjectAltName=" + ",".join("DNS:" + s for s in c["sans"]) +
           "\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n")
        _ossl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", f + ".key",
              "-out", f + ".csr", "-subj", "/CN=" + f, cwd=cdir)
        _ossl("x509", "-req", "-in", f + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-set_serial",
              str(1000 + i), "-days", "397", "-extfile", f + ".ext", "-out", f + ".crt", cwd=cdir)
        info = subprocess.run([openssl_bin(), "x509", "-in", f + ".crt", "-noout", "-serial", "-startdate", "-enddate",
                               "-issuer"], cwd=cdir, check=True, capture_output=True, text=True).stdout
        kv = dict(line.split("=", 1) for line in info.strip().splitlines())
        nb = datetime.strptime(kv["notBefore"].replace("  ", " "), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        na = datetime.strptime(kv["notAfter"].replace("  ", " "), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        entries.append({"id": i, "issuer_name": kv["issuer"].strip(), "common_name": f, "dns_names": c["sans"],
                        "name_value": "\n".join(c["sans"]), "serial_number": kv["serial"].strip().lower(),
                        "not_before": nb.isoformat(), "not_after": na.isoformat(), "entry_timestamp": nb.isoformat()})
        for ext in (".csr", ".ext"):
            os.remove(os.path.join(cdir, f + ext))
    return entries


def write_pdns(m, out):
    if "pdns" in m:
        _w(os.path.join(out, "ct", "www", PDNS_PATH.lstrip("/")),
           json.dumps({"source": "range-lab-pdns", "domain": m["domain"], **m["pdns"]}, indent=1) + chr(10))


def write_ct(m, out, entries):
    _w(os.path.join(out, "ct", "www", CT_PATH.lstrip("/")),
       json.dumps({"log": "range-lab-ct", "domain": m["domain"], "entries": entries}, indent=1) + "\n")
    _w(os.path.join(out, "ct", "www", "index.html"), "range lab CT log (gia lap). Xem " + CT_PATH + "\n")


# ---------------------------------------------------------------- build
class BuildDirInUse(RuntimeError):
    """Thu muc build dang giu log cua MOT run khac (da chot) -> khong duoc dung de len (su co 11/12: log tho vong 0 mat)."""


def protected_reason(out):
    """Ly do thu muc `out` khong duoc ghi de: co run_manifest.json (finalize_run da chot) hoac log da nen .zst. None neu
    an toan."""
    if not os.path.isdir(out):
        return None
    if os.path.exists(os.path.join(out, "run_manifest.json")):
        return "co run_manifest.json (run da chot)"
    for d, _, fs in os.walk(out):
        z = next((f for f in fs if f.endswith(".zst")), None)
        if z:
            return "co log da nen " + os.path.relpath(os.path.join(d, z), out).replace(os.sep, "/")
    return None


def build_dir_for(template_id, seed, slot=0, run_tag=None):
    """build/<v>[@s<k>][@<tag>]; tag = run_tag hoac bien moi truong RECON_RUN_TAG (che do/luot rieng)."""
    sl = slot if isinstance(slot, Slot) else Slot(slot)
    tag = run_tag or os.environ.get("RECON_RUN_TAG") or ""
    base = sl.build_dir(BUILD, f"{template_id}-s{seed}")
    return base + (f"@{tag}" if tag else "")


def build(template_id, seed, out=None, certs=True, et_open=True, slot=0, mode="full", gt3=False, run_tag=None):
    """slot k: manifest khe k = translate_manifest(manifest logic) (ten/IP/mang rieng); hash tra ve = hash LOGIC
    (bat bien theo khe). mode ceiling: bo Suricata, Zeek chi khi needs_zeek.
    Thu muc: out hoac build_dir_for(..., run_tag); KHONG BAO GIO de len thu muc giu log run khac (BuildDirInUse)."""
    sl = slot if isinstance(slot, Slot) else Slot(slot)
    m0 = resolve(template_id, seed)
    h = manifest_hash(m0)
    if sl.k or mode != "full":
        m = translate_manifest(m0, sl)
        m["slot"]["logical_sha256"] = h
        m["slot"]["mode"] = mode
        m["slot"]["sensors"] = sensors_for(m0, mode)
    else:
        m = m0                               # khe 0 + full: resolved_manifest.json giu nguyen byte nhu truoc
    out = out or build_dir_for(template_id, seed, sl, run_tag)
    why = protected_reason(out)
    if why:
        raise BuildDirInUse(f"{out}: {why} -> dung run_tag/RECON_RUN_TAG (thu muc rieng) hoac luu tru thu muc cu truoc")
    if os.path.isdir(out):
        HE.safe_rmtree(out)                     # Linux: log cu do container root ghi -> reclaim roi xoa
    os.makedirs(out)
    roles = [h["role"] for h in m["hosts"]]
    sec = {f"{r}_{k}": secrets.token_urlsafe(16) for r in roles for k in ("db_pw", "admin_pw", "root_pw")}
    _w(os.path.join(out, "secrets.json"), json.dumps(sec, indent=1, sort_keys=True) + "\n")
    render_dns(m, out)
    v1.write_suricata(out, et_open=et_open and sensors_for(m0, mode)["suricata"],
                      target_cidr=m["network"]["target_cidr"])
    v1.write_zeek(out)
    render_compose(m, out, sec, et_open, mode, gt3=gt3)
    entries = make_certs(m, out) if certs and m["tls"]["certs"] else []
    if not certs:
        os.makedirs(os.path.join(out, "certs"), exist_ok=True)
    write_ct(m, out, entries)
    write_pdns(m, out)
    _w(os.path.join(out, "roe.json"), json.dumps({**m["roe"], "resolver": m["dns"]["ip"], "network": sl.net},
                                                 indent=2, sort_keys=True) + "\n")
    with open(os.path.join(out, "resolved_manifest.json"), "wb") as fh:
        fh.write(manifest_bytes(m))
    _w(os.path.join(out, "resolved_manifest.sha256"),
       (h if m is m0 else manifest_hash(m) + f"  (logic {h})") + "  resolved_manifest.json\n")
    return out, m, h


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--template", required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--out")
    ap.add_argument("--no-certs", action="store_true")
    ap.add_argument("--no-et-open", action="store_true")
    a = ap.parse_args(argv)
    out, m, h = build(a.template, a.seed, a.out, certs=not a.no_certs, et_open=not a.no_et_open)
    print(f"{out}\nmanifest sha256 {h}\n{json.dumps(summary(m))}")


if __name__ == "__main__":
    main()
