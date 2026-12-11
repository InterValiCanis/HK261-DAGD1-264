"""HTTP 1 request, KHONG theo redirect, chay TRONG container lab (python:3.12-alpine, chi stdlib).

    python labhttp.py <scheme> <connect_host> <port> <path> [host_header]   -> in JSON 1 dong

Dung http.client: khong half-close socket (Node dong ket noi khi client gui FIN som), khong redirect,
TLS khong kiem cert (cert lab CA) nhung gui SNI = host_header.
"""
import hashlib, http.client, json, ssl, sys, time

UA = "Mozilla/5.0 (range-lab-oracle)"
MAX_BODY = 4 * 1024 * 1024
# TRAN CHUNG cho moi QUYET DINH dua tren than (phan loai, soft-404, liet ke thu muc, trich link, cong nghe, exposure,
# lam nong) - oracle, bo cham va attacker dung CUNG tran (Q1). = reconf.classify.BODY_CAP (test kiem trung).
BODY_CAP = 256 * 1024
# Ngoai le khai bao: tai lieu PHAN TICH NGUYEN KHOI (JS bundle, OpenAPI, sitemap/robots, nguon thu dong JSON) - attacker,
# oracle khong co doi ung; cat giua chung lam hong JSON / mat duong dan. Bang MAX_BODY (gioi han doc thuc te truoc day).
DOC_CAP = MAX_BODY
LOG_HEAD = 4096                       # CHI phan luu log (res_*.json cua oracle) bi cat ngan


DEFAULT_PORT = {"http": 80, "https": 443}
# Vi du goc loi: /support/logs cua Juice Shop (serve-index) nhung style.css 4610 B + icon base64 vao <style> TRUOC
# danh sach tep -> ten tep nam sau byte ~6800 (ngoai 4 KiB cu).


def host_value(host, scheme, port):
    """Gia tri header Host theo RFC 9110 7.2: host[:port], KEM cong khi cong khac mac dinh cua scheme.
    Thieu cong -> app dung Location tuyet doi tu Host (Apache UseCanonicalName Off, Traefik dashboard) tra ve URL
    MAT cong -> redirect bi coi la sang origin khac (chan doan M3 vong 0)."""
    if host.startswith("[") or ":" in host:
        return host
    return host if int(port) == DEFAULT_PORT.get(scheme) else f"{host}:{port}"


def fetch(scheme, connect_host, port, path, host_header=None, timeout=10, method="GET", headers=None, head=BODY_CAP):
    host_header = host_value(host_header or connect_host, scheme, port)
    t0 = time.monotonic()
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(connect_host, port, timeout=timeout, context=ctx)
            conn._tunnel_host = None
            # SNI theo vhost: ket noi toi connect_host nhung server_hostname = host_header
            conn.sock = ctx.wrap_socket(__import__("socket").create_connection((connect_host, port), timeout),
                                        server_hostname=host_header.split(":")[0])
        else:
            conn = http.client.HTTPConnection(connect_host, port, timeout=timeout)
        h = {"Host": host_header, "User-Agent": UA, "Accept": "*/*", "Connection": "close"}
        h.update(headers or {})
        conn.request(method, path, headers=h)
        r = conn.getresponse()
        body = r.read(MAX_BODY)
        conn.close()
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        cl = hdrs.get("content-length")
        declared = int(cl) if cl and cl.isdigit() else None
        return {"status": r.status, "headers": hdrs, "location": hdrs.get("location"),
                "body_sha256": hashlib.sha256(body).hexdigest(), "length": len(body),
                # than ngan hon Content-Length da khai: muc tieu/proxy cat phan hoi (chi ghi nhan, khong doi hanh vi)
                "declared_length": declared, "short": declared is not None and len(body) < declared,
                # truncated: than (da doc, toi MAX_BODY) dai hon phan dung de quyet dinh -> quyet dinh tren tien to
                "truncated": len(body) > head, "read_capped": len(body) >= MAX_BODY,
                "body_head": body[:head].decode("utf-8", "replace"), "ms": int((time.monotonic() - t0) * 1000)}
    except Exception as e:  # noqa: BLE001
        return {"status": None, "error": f"{type(e).__name__}: {e}"[:300], "ms": int((time.monotonic() - t0) * 1000)}


if __name__ == "__main__":
    a = sys.argv[1:]
    keep_head = "--head" in a or "--doc" in a  # lam nong: can than (danh sach /support/logs) de biet app da ghi log
    doc = "--doc" in a                        # kiem thanh phan tai lieu API (TASK 25): doc toi DOC_CAP
    a = [x for x in a if x not in ("--head", "--doc")]
    r = fetch(a[0], a[1], int(a[2]), a[3], a[4] if len(a) > 4 else None, head=DOC_CAP if doc else BODY_CAP)
    if not keep_head:
        r.pop("body_head", None)
    print(json.dumps(r))
