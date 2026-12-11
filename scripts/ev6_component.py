"""Kiem thanh phan EV6 (truoc lab): Zeek 6.0.4 + misc/scan (nguong mac dinh) tren pcap TONG HOP, container --network none.

    python scripts/ev6_component.py   -> exports/ev/ev6_component.{json,md}; exit 0 khi dat

Fixture: mot nguon quet 20 cong cua mot dich (SYN, dich tra RST = REJ):
  fast : 20 cong trong 20 s (1 cong/s)      -> PHAI co notice Scan::Port_Scan (>= 15 cong / 5 phut)
  slow : 20 cong gian 30 s / cong (10 phut) -> KHONG duoc co notice (moi cua so 5 phut <= 10 cong)
Lab KHONG duoc dung; khong goi tin nao ra mang (container --network none, doc pcap).
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
import compose as C  # noqa: E402
from reconf.lib import storage as ST  # noqa: E402

OUT = os.path.join(ROOT, "exports", "ev", "ev6_component")
SRC, DST = (10, 10, 0, 9), (10, 10, 0, 50)
T0 = 1765440000.0


def _ip(src, dst, payload):
    hdr = struct.pack("!BBHHHBBH4B4B", 0x45, 0, 20 + len(payload), 1, 0, 64, 6, 0, *src, *dst)
    return hdr + payload


def _tcp(sport, dport, seq, ack, flags):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 1024, 0, 0)


def _frame(src, dst, tcp):
    return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + _ip(src, dst, tcp)


def write_pcap(path, spacing_s, ports=range(1001, 1021)):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        t = T0
        for k, p in enumerate(ports):
            sport = 40000 + k
            for ts, fr in ((t, _frame(SRC, DST, _tcp(sport, p, 1000, 0, 0x02))),            # SYN
                           (t + 0.001, _frame(DST, SRC, _tcp(p, sport, 0, 1001, 0x14)))):  # RST+ACK
                sec = int(ts)
                fh.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(fr), len(fr)) + fr)
            t += spacing_s


def zeek_notices(pcap_dir, name):
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{pcap_dir}:/w", "-w", "/w/" + name,
                        C._ZEEK, "sh", "-c", f"zeek -C -r /w/{name}.pcap misc/scan >/dev/null 2>&1; "
                                             "cat notice.log 2>/dev/null || true"],
                       capture_output=True, text=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
    notes = [ln.split("\t") for ln in r.stdout.splitlines() if ln and not ln.startswith("#")]
    return [x for x in notes if any(f.startswith("Scan::") for f in x)], r.stderr[-400:]


def main():
    t = time.monotonic()
    res = {"zeek_image": C._ZEEK, "cases": {}}
    with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, "build")) as d:
        for name, spacing, want in (("fast", 1.0, True), ("slow", 30.0, False)):
            os.makedirs(os.path.join(d, name), exist_ok=True)
            write_pcap(os.path.join(d, name + ".pcap"), spacing)
            notes, err = zeek_notices(d, name)
            res["cases"][name] = {"spacing_s": spacing, "ports": 20, "scan_notices": len(notes),
                                  "expect_notice": want, "ok": bool(notes) == want, "stderr": err or None}
    res["ok"] = all(c["ok"] for c in res["cases"].values())
    res["seconds"] = round(time.monotonic() - t, 1)
    ST.write_json_atomic(OUT + ".json", res)
    ST.write_text_atomic(OUT + ".md", "# EV6 — kiểm thành phần Zeek misc/scan (pcap tổng hợp, --network none)\n\n" +
                         "\n".join(f"- {k}: 20 cổng, giãn {c['spacing_s']} s → {c['scan_notices']} notice Scan::* "
                                   f"(kỳ vọng {'có' if c['expect_notice'] else 'không'}) — {'ĐẠT' if c['ok'] else 'KHÔNG ĐẠT'}"
                                   for k, c in res["cases"].items()) +
                         f"\n\nKết quả: **{'ĐẠT' if res['ok'] else 'KHÔNG ĐẠT'}** ({res['seconds']} s)\n")
    print(json.dumps(res, indent=1))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
