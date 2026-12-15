"""Kiểm luật REDIRECT web -> proxy L7 của cổng 33b trên KERNEL THẬT, không cần lab (vài giây).

    docker run --rm --network none --cap-add NET_ADMIN -v <repo>/src:/src:ro -v <repo>/scripts:/w:ro \
        --entrypoint python range/legacy-gate:33b /w/cc33b_redirect.py

Netns riêng, không mạng: eth0 = giao diện dummy mang IP cổng; công cụ (uid 1000) nối tới endpoint web và tới một cổng
không phải web. Kỳ vọng: endpoint web tới được proxy cục bộ; cổng khác bị từ chối (không có tiến trình NFQUEUE -> hết giờ);
sau khi cạn ngân sách proxy vẫn nhận kết nối (proxy tự từ chối request). In JSON một dòng, rc 0 nếu đạt."""
import json
import os
import socket
import subprocess
import sys
import threading

sys.path[:0] = ["/src"]
from reconf.gate import legacy_gate as G  # noqa: E402

WEB, OTHER, PORT = ("10.99.0.11", 80), ("10.99.0.11", 5432), 15001


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


def connect(dst):
    """Nối TCP với uid công cụ (tiến trình con) -> 'ok' | tên lỗi."""
    code = ("import os,socket,sys\nos.setgid(1000);os.setuid(1000)\ns=socket.socket();s.settimeout(2)\n"
            "try:\n s.connect((sys.argv[1],int(sys.argv[2])));print(s.recv(8).decode() or 'empty')\n"
            "except Exception as e: print(type(e).__name__)")
    return sh(sys.executable, "-c", code, dst[0], str(dst[1])).stdout.strip()


def main():
    for a in (("link", "add", "eth0", "type", "dummy"), ("addr", "add", "10.99.0.1/24", "dev", "eth0"),
              ("link", "set", "eth0", "up"), ("link", "set", "lo", "up")):
        r = sh("ip", *a)
        if r.returncode:
            raise SystemExit(f"ip {a}: {r.stderr}")
    cfg = G.GateConfig({"allow_cidrs": ["10.99.0.0/24"], "resolver": "10.99.0.53"}, "0.0.0.0/32")
    r = sh("iptables-restore", input=G.shared_ns_rules(cfg, {WEB: {}}, proxy_port=PORT))
    if r.returncode:
        raise SystemExit(r.stderr)
    srv = socket.create_server(("127.0.0.1", PORT))

    def serve():
        while True:
            c, _ = srv.accept()
            c.sendall(b"proxy")
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    res = {"web": connect(WEB), "other": connect(OTHER)}
    res["budget_rc"] = [sh(*c).returncode for c in G.shared_budget_rules()]
    res["web_after_cut"] = connect(WEB)
    res["ok"] = (res["web"] == "proxy" and res["other"] not in ("proxy", "empty") and res["web_after_cut"] == "proxy"
                 and not any(res["budget_rc"]))
    print(json.dumps(res))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
