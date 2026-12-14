"""TASK 34a: máy chủ 3 nguồn thụ động giả lập trong lab (v2+passive) — chạy trong container python ghim digest, chỉ stdlib.

    python /pp/passive_plus_server.py --data /pp/data.json --cert /pp/pp.crt --key /pp/pp.key --log /logs/access.jsonl

Định tuyến theo Host (không phân biệt hoa thường, bỏ cổng):
- crt.sh            : GET /?q=<mẫu>&output=json  -> mảng JSON đúng trường crt.sh (CÙNG log CT giả lập của lab)
- web.archive.org   : GET /cdx/search/cdx?url=…  -> CDX (json|text, fl, collapse=urlkey, limit); nghe CẢ http:80 và https:443
- rdap.passive.lab  : GET /domain/<tên>, /ip/<địa chỉ> -> application/rdap+json (RFC 9083); không có -> 404 RDAP
Mọi yêu cầu ghi một dòng JSON (t, cổng, host, đường dẫn, mã, byte) vào --log — để đếm và kiểm nguồn đã được dùng.
"""
import argparse
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import passive_plus as PP  # noqa: E402

DATA = {}
LOG_LOCK = threading.Lock()
LOG_PATH = None


def _m():
    """manifest tối thiểu cho các hàm rdap_* (domain + target_cidr)."""
    return {"domain": DATA["domain"], "network": {"target_cidr": DATA["target_cidr"]}}


class H(BaseHTTPRequestHandler):
    server_version = "range-passive-plus/1"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, ctype, body):
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)
        with LOG_LOCK, open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"t": round(time.time(), 3), "port": self.server.server_address[1],
                                 "client": self.client_address[0], "host": self.headers.get("Host", ""),
                                 "method": self.command, "path": self.path, "code": code, "bytes": len(b)}) + "\n")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":", 1)[0].lower().rstrip(".")
        u = urlsplit(self.path)
        if host == "crt.sh":
            q = parse_qs(u.query)
            if u.path in ("/", "") and q.get("q"):
                rows = PP.crtsh_query(DATA["crtsh"], q["q"][0])
                if (q.get("output") or [""])[0] == "json":
                    return self._send(200, "application/json", json.dumps(rows))
                return self._send(200, "text/html", "<html><body>" + "".join(
                    f"<p>{r['id']} {r['name_value']}</p>" for r in rows) + "</body></html>")
            return self._send(200, "text/html", "<html><body>crt.sh (range lab, giả lập)</body></html>")
        if host == "web.archive.org":
            if u.path.rstrip("/") == "/cdx/search/cdx":
                ctype, body = PP.cdx_query(DATA["cdx"], u.query)
                return self._send(200, ctype, body)
            return self._send(404, "text/plain", "not found\n")
        if host == "rdap.passive.lab":
            parts = [p for p in u.path.split("/") if p]
            obj = None
            if len(parts) == 2 and parts[0] == "domain":
                obj = PP.rdap_domain(_m(), parts[1])
            elif len(parts) == 2 and parts[0] == "ip":
                obj = PP.rdap_ip(_m(), parts[1])
            if obj is None:
                return self._send(404, "application/rdap+json", json.dumps(
                    {"rdapConformance": ["rdap_level_0"], "errorCode": 404, "title": "Not Found"}))
            return self._send(200, "application/rdap+json", json.dumps(obj))
        return self._send(404, "text/plain", "unknown host\n")


def serve(port, ctx=None):
    srv = ThreadingHTTPServer(("0.0.0.0", port), H)
    if ctx is not None:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main(argv=None):
    global LOG_PATH
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--log", required=True)
    ap.add_argument("--http-port", type=int, default=80)
    ap.add_argument("--https-port", type=int, default=443)
    a = ap.parse_args(argv)
    with open(a.data, encoding="utf-8") as f:
        DATA.update(json.load(f))
    LOG_PATH = a.log
    os.makedirs(os.path.dirname(a.log) or ".", exist_ok=True)
    serve(a.http_port)
    if a.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.cert, a.key)
        serve(a.https_port, ctx)
    print("passive-plus ready", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
