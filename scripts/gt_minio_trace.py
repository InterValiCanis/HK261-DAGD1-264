"""GT v3 (Nhat ky dac ta 11/12 ~20:40, §2.3 MinIO): thu trace HTTP cua CHINH MinIO (admin API /minio/admin/v3/trace,
ky SigV4 bang khoa root cua lab) lam log phia may chu. CHI dung khi dung GT (che do gt3); khong doi cau hinh MinIO.

    python gt_minio_trace.py <host> <port> <access> <secret> <out.jsonl> <stopfile> [max_s]

Chay trong container python cua lab (stdlib). Ghi moi su kien trace (JSON, 1 dong) toi khi <stopfile> xuat hien.
"""
import datetime
import hashlib
import hmac
import http.client
import json
import os
import sys
import time

EMPTY = hashlib.sha256(b"").hexdigest()


def _h(k, msg):
    return hmac.new(k, msg.encode(), hashlib.sha256).digest()


def sign(method, host, path, query, access, secret, region="us-east-1", service="s3", now=None):
    """AWS SigV4 (header) cho request khong than. Tra dict header."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    amzdate, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    cq = "&".join(f"{k}={v}" for k, v in sorted(query.items()))
    hdrs = {"host": host, "x-amz-content-sha256": EMPTY, "x-amz-date": amzdate}
    signed = ";".join(sorted(hdrs))
    creq = "\n".join([method, path, cq, "".join(f"{k}:{hdrs[k]}\n" for k in sorted(hdrs)), signed, EMPTY])
    scope = f"{day}/{region}/{service}/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, hashlib.sha256(creq.encode()).hexdigest()])
    key = _h(_h(_h(_h(("AWS4" + secret).encode(), day), region), service), "aws4_request")
    sig = hmac.new(key, sts.encode(), hashlib.sha256).hexdigest()
    return {"Host": host, "X-Amz-Date": amzdate, "X-Amz-Content-Sha256": EMPTY,
            "Authorization": f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed}, Signature={sig}"}


def main(host, port, access, secret, out, stop, max_s=3600):
    port = int(port)
    path, query = "/minio/admin/v3/trace", {"all": "true"}
    hostport = f"{host}:{port}"
    conn = http.client.HTTPConnection(host, port, timeout=5)
    conn.request("GET", path + "?all=true", headers=sign("GET", hostport, path, query, access, secret))
    r = conn.getresponse()
    if r.status != 200:
        sys.stderr.write(f"trace status {r.status}: {r.read(500)!r}\n")
        return 2
    open(out + ".ready", "w").close()
    t0 = time.monotonic()
    buf = b""
    n = 0
    with open(out, "a", encoding="utf-8") as fh:
        while time.monotonic() - t0 < float(max_s) and not os.path.exists(stop):
            try:
                chunk = r.read1(65536)          # HTTPResponse.read1 giai ma chunked (r.fp.read1 thi KHONG)
            except TimeoutError:
                continue
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.strip()
                if line:
                    try:
                        if not isinstance(json.loads(line), dict):
                            continue
                    except ValueError:
                        continue
                    fh.write(line.decode("utf-8", "replace") + "\n")
                    fh.flush()
                    n += 1
    sys.stderr.write(f"trace events {n}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
