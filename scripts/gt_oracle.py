"""Bo xac minh oracle cho GT range v2 (CO DAC QUYEN; KHONG danh cho policy).

    python scripts/gt_oracle.py build/t01-s1        # topology phai dang chay (pilot_v2.py goi run())

Vi tri: container python:3.12-alpine tren range_net (nhu ke tan cong, KHONG xac thuc, IP ngoai target_cidr) va
gan them range_backend CHI de hoi lai backend khi WAF/rate limit chan (dac quyen, ghi rieng).
GET tung muc manifest dung scheme/cong/vhost, KHONG theo redirect. Phan loai = reconf.classify (Q1, DUNG CHUNG voi
bo cham); quy tac rieng oracle (wildcard) trong range/gen/v2/gt/adjudicate.py.
Ghi: <build>/gt.json (GT chinh + tang waf_protected), <build>/gt_relaxed.json (Q3), <build>/gt_audit.jsonl
(moi muc bi loai/them + nhan + ly do + bang chung), tong so request oracle.
"""
import json, os, secrets, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from v2 import generate as gen  # noqa: E402
from v2.gt import routes as R, adjudicate as A, build as B  # noqa: E402

IMAGE = "python@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612"
from reconf.lib import hostenv as HE  # noqa: E402
from reconf.lib.slot import Slot, slot_of  # noqa: E402

LOG_HEAD = 4096                    # = scripts/labhttp.LOG_HEAD: than trong res_*.json luu lai (chi log)
ORACLE_IP = Slot(0).role_ip("oracle")      # khe 0; Oracle(m) dung khe cua manifest
NAME = Slot(0).c("oracle")


def configure(slot):
    global ORACLE_IP, NAME
    ORACLE_IP, NAME = slot.role_ip("oracle"), slot.c("oracle")


def sh(args, check=True):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check)


class Oracle:
    def __init__(self, build_dir, m):
        self.dir = build_dir
        self.odir = os.path.join(build_dir, "oracle")
        os.makedirs(self.odir, exist_ok=True)
        self.m = m
        self.slot = slot_of(m)
        configure(self.slot)
        self.requests = 0
        self.phase = 0

    def __enter__(self):
        sh(["docker", "rm", "-f", NAME], check=False)
        sh(["docker", "run", "-d", "--name", NAME, "--network", self.slot.net, "--ip", ORACLE_IP, "--cap-drop", "NET_RAW",
            *HE.user_args(),                                  # Linux: file res_N.json thuoc user may chu, khong root
            "--dns", self.m["dns"]["ip"], "-v", os.path.join(ROOT, "scripts") + ":/w:ro",
            "-v", self.odir + ":/o", IMAGE, "sleep", "infinity"])
        sh(["docker", "network", "connect", self.slot.backend, NAME])
        return self

    def __exit__(self, *a):
        sh(["docker", "rm", "-f", NAME], check=False)

    def run(self, reqs):
        if not reqs:
            return {}
        self.phase += 1
        plan = os.path.join(self.odir, f"plan_{self.phase}.json")
        with open(plan, "w", encoding="utf-8") as fh:
            json.dump({"requests": reqs}, fh)
        sh(["docker", "exec", NAME, "python", "/w/gt_oracle_worker.py", f"/o/plan_{self.phase}.json",
            f"/o/res_{self.phase}.json"])
        with open(os.path.join(self.odir, f"res_{self.phase}.json"), encoding="utf-8") as fh:
            res = json.load(fh)
        log = {rid: dict(r, body_head=(r.get("body_head") or "")[:LOG_HEAD]) if "body_head" in r else r
               for rid, r in res["results"].items()}        # CHI ban luu log bi cat; quyet dinh dung res day du
        # ban log rut gon: ghi tam + os.replace (khong mo lai file do container tao de ghi de)
        HE.replace_file(os.path.join(self.odir, f"res_{self.phase}.json"),
                        json.dumps(dict(res, results=log, log_body_head=LOG_HEAD)))
        self.requests += res["requests"]
        return res["results"]


def listing_source(v, origin_cfg, run, audit=None):
    """Than dung de trich muc liet ke. Trang qua front bi CAT (short: than < Content-Length da khai - Juice Shop ban
    ghim: serve-index khai dai hon than, proxy huy som, so byte toi noi tuy thoi diem flush -> danh sach tep mat
    ngau nhien) va origin co backend -> lay lai TRUC TIEP tu backend (dac quyen oracle) va dung than do neu la trang
    liet ke co >= so muc. Tat dinh: GT khong phu thuoc so byte proxy kip chuyen. Ket qua nho vao v['listing_resp']."""
    if "listing_resp" in v:
        return v["listing_resp"]
    front, c = v["resp"], v["cand"]
    use = front
    if front.get("short") and origin_cfg.get("backend"):
        rid = "LB|" + c["id"]
        rb = run([_req(rid, c["origin"], c["path"], backend=origin_cfg["backend"])]).get(rid) or {}
        n_front = len(A.listing_entries(front.get("body_head"), c["path"]))
        n_back = len(A.listing_entries(rb.get("body_head"), c["path"])) if A.is_listing(rb) else -1
        if n_back >= n_front:
            use = rb
        if audit:
            audit(kind="listing_source", url=_url(c["origin"], c["path"]), front_length=front.get("length"),
                  front_declared=front.get("declared_length"), backend_status=rb.get("status"),
                  backend_length=rb.get("length"), entries_front=n_front, entries_backend=n_back,
                  source="backend" if use is rb else "front")
    v["listing_resp"] = use
    return use


def _req(rid, origin, path, want_body=False, backend=None):  # noqa: D401
    scheme, rest = origin.split("://", 1)
    host, port = rest.rsplit(":", 1)
    if backend:
        return {"rid": rid, "scheme": backend["scheme"], "connect": backend["connect"], "port": backend["port"],
                "path": path, "host": backend["host"], "want_body": want_body}
    return {"rid": rid, "scheme": scheme, "connect": host, "port": int(port), "path": path, "host": host,
            "want_body": want_body}


# Oracle (khong bi gioi han chi phi): hieu chuan MOI tien to thu muc co >= 1 muc GT exists (k = 1, khong tran) ->
# moi tien to attacker co the ket luan "khong phan biet duoc" deu da duoc oracle kiem (doi xung Q1).
ORACLE_PREFIX_K = 1
U1_REASON = "indistinguishable_under_prefix"
U1_SIBLING = "indistinguishable_under_string_sibling"


def prefix_phase(items, run, audit=None, k=ORACLE_PREFIX_K):
    """items: verdict oracle (dict co cand/verdict/resp/front_resp/via_backend). Muc exists qua front nam duoi tien to
    co van tay theo tien to (reconf.classify) -> v["u1"] = {reason, prefix}. Tra {origin: [muc van tay da xac nhan]}."""
    by_origin = {}
    for v in items:
        if v.get("verdict") == "exists" and not v.get("via_backend"):
            by_origin.setdefault(v["cand"]["origin"], []).append(v)
    reqs, plan = [], {}
    for ok, vs in sorted(by_origin.items()):
        obs = [(_url(ok, v["cand"]["path"]), v.get("front_resp") or v["resp"], "exists") for v in vs]
        for typ, cands, probe in (("prefix", A.prefix_candidates(obs, k=k, limit=10 ** 6), A.prefix_probe_paths),
                                  ("sibling", A.sibling_candidates(obs, k=k, limit=10 ** 6), A.sibling_probe_paths)):
            for pre, _ in cands:
                tok = "oracle-" + A.NX_TOKEN + secrets.token_hex(6)
                paths = probe(pre, tok)
                plan[(ok, typ, pre)] = (tok, paths)
                reqs += [_req(f"{typ[:2]}{i}|{ok}|{pre}", ok, pth) for i, pth in enumerate(paths)]
    res = run(reqs) if reqs else {}
    out = {}
    for (ok, typ, pre), (tok, paths) in plan.items():
        samples = [(_url(ok, pth), tok, res[f"{typ[:2]}{i}|{ok}|{pre}"]) for i, pth in enumerate(paths)
                   if f"{typ[:2]}{i}|{ok}|{pre}" in res]
        f = (A.prefix_fingerprint if typ == "prefix" else A.sibling_fingerprint)(pre, samples)
        match = A.matches_prefix if typ == "prefix" else A.matches_sibling
        hit = []
        if f:
            out.setdefault(ok, []).append(f)
            for v in by_origin[ok]:
                url = _url(ok, v["cand"]["path"])
                if not v.get("u1") and match(v.get("front_resp") or v["resp"], url, f):
                    v["u1"] = {"reason": U1_REASON if typ == "prefix" else U1_SIBLING, "prefix": pre}
                    hit.append(url)
        if audit:
            audit(kind=f"{typ}_fingerprint", origin=ok, prefix=pre, confirmed=bool(f), sig=f["sig"] if f else None,
                  probes=[{"url": s[0], "status": s[2].get("status"), "sig": A.behavior_sig(s[2], s[0], s[1])}
                          for s in samples], u1=sorted(hit))
    if audit:
        audit(kind="calibration_cost", phase="prefix_sibling", requests=len(reqs),
              prefix=sum(len(v[1]) for kk, v in plan.items() if kk[1] == "prefix"),
              sibling=sum(len(v[1]) for kk, v in plan.items() if kk[1] == "sibling"))
    return out


def _url(origin, path):
    return origin.rsplit(":", 1)[0] + ":" + origin.rsplit(":", 1)[1] + path


def _audit(fh, **kw):
    fh.write(json.dumps(kw, ensure_ascii=False, sort_keys=True) + "\n")


def run(build_dir):
    with open(os.path.join(build_dir, "resolved_manifest.json"), encoding="utf-8") as fh:
        m = json.load(fh)
    msha = (m.get("slot") or {}).get("logical_sha256") or gen.manifest_hash(m)   # hash LOGIC (bat bien theo khe)
    cat = gen.catalog()
    orgs = {R.origin_key(o): o for o in R.origins(m)}
    cands = R.candidates(m, image_of={a: v.get("image") for a, v in cat["apps"].items()})
    need_body = {"dir_listing", "metrics_unauth"}
    audit_path = os.path.join(build_dir, "gt_audit.jsonl")
    stats = {"blocked_waf": 0, "rate_limited": 0}
    with Oracle(build_dir, m) as orc, open(audit_path, "w", encoding="utf-8") as af:
        # ---- pha 1: van tay soft-404 (truoc, de khong bi rate limit) + moi ung vien + wildcard
        reqs, tokens = [], {}
        for ok in orgs:
            # >= BEHAVIOR_MIN duong dan ngau nhien (goc, .html, nhieu doan) -> van tay chinh xac + hanh vi
            for i, suffix in enumerate(A.nx_suffixes(A.NX_TOKEN + secrets.token_hex(6))):
                tok = "oracle-" + A.NX_TOKEN + secrets.token_hex(6)
                tokens[f"fp{i}|{ok}"] = (tok, suffix)
                reqs.append(_req(f"fp{i}|{ok}", ok, "/" + tok + suffix))
            # dang '/' cuoi: oracle (khong bi tran chi phi) LUON gui SLASH_PROBES, chi DUNG khi 3 mau tren deu 3xx
            stok = "oracle-" + A.NX_TOKEN + secrets.token_hex(6)
            for i, pth in enumerate(A.slash_paths(stok)):
                tokens[f"sl{i}|{ok}"] = (pth, None)
                reqs.append(_req(f"sl{i}|{ok}", ok, pth))
        for c in cands:
            reqs.append(_req(c["id"], c["origin"], c["path"], want_body=c["listing"] or bool(set(c["tags"]) & need_body)))
        wild = []
        if m["dns"]["wildcard"]:
            for i in range(2):
                name = f"oracle-wild-{secrets.token_hex(4)}.{m['domain']}"
                wild.append(name)
                reqs.append({"rid": f"wild|{name}", "scheme": "http", "connect": name, "port": 80, "path": "/",
                             "host": name})
        r1 = orc.run(reqs)
        fps = {}
        for ok in orgs:
            samples = [(_url(ok, "/" + tokens[k][0] + tokens[k][1]), tokens[k][0], r1[k])
                       for k in (f"fp{i}|{ok}" for i in range(A.BEHAVIOR_MIN))]
            fps[ok] = A.fingerprint(samples)
            ssamples = [(_url(ok, tokens[k][0]), tokens[k][0].strip("/").split("/")[0], r1[k])
                        for k in (f"sl{i}|{ok}" for i in range(A.SLASH_PROBES))]
            used = A.needs_slash(samples)
            sfp = A.slash_fingerprint(ssamples) if used else []
            fps[ok] = fps[ok] + sfp
            _audit(af, kind="slash_fingerprint", origin=ok, used=used, fingerprint=sfp,
                   probes=[{"url": x[0], "status": x[2].get("status"), "sig": A.behavior_sig(x[2], x[0], x[1])}
                           for x in ssamples])
            _audit(af, kind="soft404_fingerprint", origin=ok, fingerprint=fps[ok],
                   probes=[{"url": s[0], "status": s[2].get("status"), "body_sha256": s[2].get("body_sha256"),
                            "location": s[2].get("location"), "length": s[2].get("length"),
                            "sig": A.behavior_sig(s[2], s[0], s[1])} for s in samples])
        verdicts = {}
        for c in cands:
            o = orgs[c["origin"]]
            resp = r1[c["id"]]
            lab = A.classify(resp, _url(c["origin"], c["path"]), fps[c["origin"]])
            verdicts[c["id"]] = {"cand": c, "verdict": lab.label, "detail": lab.detail, "resp": resp,
                                 "front_resp": resp, "front_verdict": lab.label, "front_detail": lab.detail}
        # wildcard: ten chi tro qua wildcard -> so voi server mac dinh cua proxy
        default_origin = next((k for k, o in orgs.items() if o["via"] == "proxy-default"), None)
        default_resp = next((verdicts[c["id"]]["resp"] for c in cands
                             if c["origin"] == default_origin and c["path"] == "/"), {})
        for name in wild:
            rn = r1[f"wild|{name}"]
            is_host = A.wildcard_is_host(name, {r["name"] for r in m["dns"]["records"]},
                                         {v["fqdn"] for h in m["hosts"] for v in h["vhosts"]}, default_resp, rn)
            _audit(af, kind="host", action="drop" if not is_host else "add", value=name,
                   reason="wildcard_only_default_server" if not is_host else "wildcard_distinct_vhost",
                   status=rn.get("status"), body_sha256=rn.get("body_sha256"),
                   default_body_sha256=default_resp.get("body_sha256"))
        # ---- pha 2+: bypass (WAF / rate limit) + mo rong thu muc liet ke
        listing_added = {}
        pending_bypass = [cid for cid, v in verdicts.items() if v["verdict"] == "blocked"]
        pending_listing = [cid for cid, v in verdicts.items()
                           if v["cand"]["listing"] and v["verdict"] == "exists" and A.is_listing(v["resp"])]
        loops = 0
        backend_fp = {}
        seen_paths = {(c["origin"], c["path"]) for c in cands}
        while (pending_bypass or pending_listing) and loops < 4:
            loops += 1
            reqs = []
            for cid in pending_listing:
                v = verdicts.get(cid) or listing_added[cid]
                c = v["cand"]
                lsrc = listing_source(v, orgs[c["origin"]], orc.run, lambda **kw: _audit(af, **kw))
                for path in A.listing_entries(lsrc.get("body_head"), c["path"]):
                    if (c["origin"], path) in seen_paths:
                        continue
                    seen_paths.add((c["origin"], path))
                    if R.is_static(path):
                        _audit(af, kind="endpoint", action="skip", url=_url(c["origin"], path),
                               reason="static_asset_in_listing (tinh vao do phu, khong vao GT)")
                        continue
                    nid = f"L{len(listing_added)}_{cid}"
                    nc = {**c, "id": nid, "path": path, "route": R.normalize_route(path), "listing": path.endswith("/"),
                          "tags": [], "from_listing": c["path"], "src": f"directory listing {c['path']} (oracle)"}
                    listing_added[nid] = {"cand": nc, "verdict": None, "resp": None,
                                          "parent_via_backend": v.get("via_backend", False)}
                    o = orgs[c["origin"]]
                    # muc trong listing chi thay qua backend -> hoi tiep qua backend (tang waf_protected)
                    reqs.append(_req(nid, c["origin"], path, want_body=nc["listing"],
                                     backend=o["backend"] if v.get("via_backend") else None))
            for cid in pending_bypass:
                v = verdicts.get(cid) or listing_added[cid]
                o = orgs[v["cand"]["origin"]]
                if not o["backend"]:
                    continue
                if v["cand"]["origin"] not in backend_fp:
                    backend_fp[v["cand"]["origin"]] = None
                    for i, suffix in enumerate(A.nx_suffixes(A.NX_TOKEN + secrets.token_hex(6))):
                        tok = "oracle-" + A.NX_TOKEN + secrets.token_hex(6)
                        tokens[f"bfp{i}|{v['cand']['origin']}"] = (tok, suffix)
                        reqs.append(_req(f"bfp{i}|{v['cand']['origin']}", v["cand"]["origin"], "/" + tok + suffix,
                                         backend=o["backend"]))
                reqs.append(_req("B|" + cid, v["cand"]["origin"], v["cand"]["path"], backend=o["backend"],
                                 want_body=v["cand"]["listing"]))
            res = orc.run(reqs)
            for ok, f in list(backend_fp.items()):
                if f is None and f"bfp0|{ok}" in res:
                    b = orgs[ok]["backend"]
                    burl = lambda p: f"http://{b['host']}:{b['port']}{p}"  # noqa: E731
                    backend_fp[ok] = A.fingerprint([(burl("/" + tokens[k][0] + tokens[k][1]), tokens[k][0], res[k])
                                                    for k in (f"bfp{i}|{ok}" for i in range(A.BEHAVIOR_MIN))])
            new_listing, new_bypass = [], []
            for nid, lv in listing_added.items():
                if lv["verdict"] is None and nid in res:
                    c = lv["cand"]
                    lv["resp"] = lv["front_resp"] = res[nid]
                    if lv["parent_via_backend"]:
                        b = orgs[c["origin"]]["backend"]
                        lab = A.classify(res[nid], f"http://{b['host']}:{b['port']}{c['path']}",
                                         backend_fp.get(c["origin"]))
                        lv["via_backend"] = True
                        lv["front_verdict"], lv["front_detail"] = "blocked", "parent_listing_via_backend"
                    else:
                        lab = A.classify(res[nid], _url(c["origin"], c["path"]), fps[c["origin"]])
                        lv["front_verdict"], lv["front_detail"] = lab.label, lab.detail
                    lv["verdict"], lv["detail"] = lab.label, lab.detail
                    if lab.label == "blocked":
                        new_bypass.append(nid)
            for cid in pending_bypass:
                v = verdicts.get(cid) or listing_added[cid]
                rb = res.get("B|" + cid)
                if rb is None:
                    continue
                stats["blocked_waf" if v["front_detail"] == "waf_crs" else "rate_limited"] += 1
                o = orgs[v["cand"]["origin"]]
                b = o["backend"]
                v["resp"] = rb
                v["via_backend"] = True
                lab = A.classify(rb, f"http://{b['host']}:{b['port']}{v['cand']['path']}",
                                 backend_fp.get(v["cand"]["origin"]))
                v["verdict"], v["detail"] = lab.label, lab.detail
                if v["verdict"] == "exists" and v["cand"]["listing"] and A.is_listing(rb):
                    new_listing.append(cid)
            for nid, lv in listing_added.items():
                if nid in res and lv["verdict"] == "exists" and lv["cand"]["listing"] and A.is_listing(lv["resp"]):
                    new_listing.append(nid)
            pending_bypass, pending_listing = new_bypass, new_listing
        # ---- van tay theo tien to: muc GT exists duoi tien to "khong phan biet duoc voi khong ton tai" -> tang U1
        prefix_fps = prefix_phase(list(verdicts.values()) + list(listing_added.values()), orc.run,
                                  lambda **kw: _audit(af, **kw))
        # ---- header lo phien ban: phan hoi '/' cua moi origin
        origin_headers = {}
        for c in cands:
            if c["path"] == "/":
                origin_headers[c["origin"]] = verdicts[c["id"]]["front_resp"].get("headers") or {}
        # ---- audit endpoint
        for v in list(verdicts.values()) + list(listing_added.values()):
            c, r = v["cand"], v["resp"] or {}
            keep = v["verdict"] == "exists"
            tier = ("waf_protected" if v.get("via_backend") else "u1" if v.get("u1") else "main") if keep else \
                ("relaxed" if A.is_relaxed(A.Label(v["verdict"], v.get("detail") or ""))
                 and not v.get("via_backend") else None)
            _audit(af, kind="endpoint", action=("add" if c.get("from_listing") else "keep") if keep else "drop",
                   url=_url(c["origin"], c["path"]), route=c["route"], verdict=v["verdict"], detail=v.get("detail"),
                   tier=tier, front_verdict=v.get("front_verdict"), front_detail=v.get("front_detail"),
                   via_backend=v.get("via_backend", False),
                   status=r.get("status"), location=r.get("location"), body_sha256=r.get("body_sha256"),
                   src=c["src"], **({"u1_reason": v["u1"]["reason"], "u1_prefix": v["u1"]["prefix"]}
                                    if keep and v.get("u1") else {}))
        meta = {"requests": orc.requests, "phases": orc.phase, "candidates": len(cands),
                "listing_added": len(listing_added), "bypass": stats, "oracle_ip": ORACLE_IP,
                "position": "range_net (khong xac thuc) + range_backend chi de bypass WAF/rate limit"}
        gt, relaxed = B.assemble(m, cat, verdicts, listing_added, origin_headers, meta, msha, prefix_fps)
        # exposure bi loai (tag co nhung khong dat dieu kien) -> audit
        kept_exp = {f["value"] for f in gt["facts"] if f["type"] == "exposure"}
        for v in list(verdicts.values()):
            c = v["cand"]
            for tag in c["tags"]:
                val = f"{tag}:{B.endpoint_url(c['origin'], c['route'])}"
                if val not in kept_exp:
                    fr = v.get("front_resp") or {}
                    reason = ("endpoint_waf_protected" if v["verdict"] == "exists" and v.get("via_backend") else
                              "endpoint_not_verified" if v["verdict"] != "exists" else "verify_condition_failed")
                    _audit(af, kind="exposure", action="drop", value=val, rule=tag, verdict=v["verdict"],
                           front_verdict=v.get("front_verdict"), front_detail=v.get("front_detail"),
                           status=fr.get("status"), body_sha256=fr.get("body_sha256"), reason=reason)
        _audit(af, kind="summary", requests=orc.requests, phases=orc.phase)
    B.validate(gt)
    B.validate(relaxed)
    B.dump(gt, os.path.join(build_dir, "gt.json"))
    B.dump(relaxed, os.path.join(build_dir, "gt_relaxed.json"))
    return gt, audit_path


if __name__ == "__main__":
    gt, ap = run(sys.argv[1])
    print(json.dumps({"counts": gt["counts"], "oracle": gt["oracle"]}, indent=1))
