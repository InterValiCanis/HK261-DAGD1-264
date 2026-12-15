"""Kiểm thành phần 33b-native, bước Nuclei (≤ 10 phút, KHÔNG dựng lab): máy chủ HTTP giả + harness cc33n trên mạng Docker
--internal. Auto-Recon đưa TÊN TRẦN cho Nuclei nên Nuclei gọi https cổng 443 trước; máy chủ giả mở cả 80 và 443 (chứng chỉ tự ký)
như proxy của lab (bản đầu chỉ mở 80 -> 0 request, 15/12 12:23). Đạt khi: engine nạp template từ đúng thư mục đã gắn, mọi đích quét xong (không treo), mọi template có kết quả
thuộc allowlist và mức info, mỗi đích nhận >= 500 request (allowlist có ~1300; Nuclei gộp request trùng).

    python scripts/cc_33n.py [--out exports/p7/legacy/cc33n.json]"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
import ar_map as A  # noqa: E402
import p33b_run as R  # noqa: E402
from reconf.lib import runner as RN, storage as ST  # noqa: E402

IMG, NET, WEB, TOOL = "range/autorecon-cc33n:da835ab1", "cc33n_net", "cc33n_web", "cc33n_tool"
SERVER = ("import http.server as h,sys\n"
          "class S(h.BaseHTTPRequestHandler):\n"
          " protocol_version='HTTP/1.1'\n"
          " def do_GET(s):\n"
          "  b=b'<html><title>Swagger UI</title><body>phpMyAdmin</body></html>'\n"
          "  s.send_response(200); s.send_header('Server','nginx/1.25.3'); s.send_header('Content-Length',str(len(b))); s.end_headers()\n"
          "  s.wfile.write(b)\n"
          " do_POST=do_HEAD=do_GET\n"
          " def log_message(s,f,*a): print('REQ',s.headers.get('Host'),s.path,flush=True)\n"
          "import ssl,threading\n"
          "t=h.ThreadingHTTPServer(('0.0.0.0',443),S); c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
          "c.load_cert_chain('/crt/s.crt','/crt/s.key'); t.socket=c.wrap_socket(t.socket,server_side=True,do_handshake_on_connect=False)\n"
          "threading.Thread(target=t.serve_forever,daemon=True).start()\n"
          "h.ThreadingHTTPServer(('0.0.0.0',80),S).serve_forever()\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "exports", "p7", "legacy", "cc33n.json"))
    a = ap.parse_args()
    sh, groups = R.sh, A.template_groups()
    clean = lambda: (sh(["docker", "rm", "-f", WEB, TOOL], check=False), sh(["docker", "network", "rm", NET], check=False))
    clean()
    t0 = time.time()
    try:
        sh(["docker", "network", "create", "--internal", NET])
        crt = tempfile.mkdtemp(prefix="cc33n_")
        sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=a.cc33n",
            "-keyout", os.path.join(crt, "s.key"), "-out", os.path.join(crt, "s.crt")])
        os.chmod(crt, 0o755)
        os.chmod(os.path.join(crt, "s.key"), 0o644)           # khoá dùng một lần, chỉ cho máy chủ giả
        sh(["docker", "run", "-d", "--name", WEB, "--network", NET, "--network-alias", "a.cc33n", "--network-alias", "b.cc33n",
            "-v", crt + ":/crt:ro", RN.PYIMG, "python", "-c", SERVER])
        time.sleep(2)
        sh(["docker", "run", "-d", "--name", TOOL, "--network", NET, *R.nuclei_mounts(), IMG, "a.cc33n", "b.cc33n"])
        rc = sh(["timeout", "540", "docker", "wait", TOOL], check=False).stdout.strip()
        lg = sh(["docker", "logs", TOOL], check=False)
        reqs = [ln.split() for ln in sh(["docker", "logs", WEB], check=False).stdout.splitlines() if ln.startswith("REQ ")]
    finally:
        clean()
    line = next((x for x in lg.stdout.splitlines() if x.startswith("CC33N ")), None)
    h = json.loads(line[6:]) if line else {}
    ids = sorted(h.get("ids") or {})
    per = {t: sum(r[1] == t for r in reqs) for t in ("a.cc33n", "b.cc33n")}
    res = {"tool_rc": rc, "harness": h, "requests": per, "distinct_paths": len({r[2] for r in reqs if len(r) > 2}),
           "ids_outside_allowlist": [i for i in ids if i.split("|")[0] not in groups],
           "ids_not_info": [i for i in ids if not i.endswith("|info")], "n_ids": len(ids),
           "images": {IMG: R.image_id(IMG), R.AR_IMG: R.image_id(R.AR_IMG)}, "stdout_tail": lg.stdout[-1500:],
           "stderr_tail": lg.stderr[-3000:], "wall_s": round(time.time() - t0, 1)}
    res["checks"] = {"finished": rc == "0" and set(h.get("done") or {}) == {"a.cc33n", "b.cc33n"}, "some_results": bool(ids),
                     "only_allowlist": not res["ids_outside_allowlist"], "only_info": not res["ids_not_info"],
                     "templates_really_ran": min(per.values()) >= 500}
    res["ok"] = all(res["checks"].values())
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    ST.write_json_atomic(a.out, res)
    print(json.dumps({k: res[k] for k in ("ok", "checks", "requests", "distinct_paths", "n_ids", "wall_s")}, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
