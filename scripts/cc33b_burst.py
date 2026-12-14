"""Kiểm thành phần 33b (cc_33b.py), chạy TRONG netns cổng với uid 1000: bắn dồn truy vấn DNS từ MỘT socket UDP (cùng
5-tuple) tới từng đích, rồi đếm trả lời. In JSON một dòng.

    python cc33b_burst.py <name> <n_per_target> <dst1> [<dst2> ...]
"""
import json
import select
import socket
import struct
import sys
import time


def query(qid, name):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return q + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)


def main():
    name, n, dsts = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
    out = {}
    socks = {}
    for d in dsts:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((d, 53))
        s.setblocking(False)
        socks[s] = d
        out[d] = {"sent": 0, "rcode": {}, "errors": 0}
    t0 = time.time()
    for i in range(n):                                     # xen kẽ các đích, không chờ: dồn vào hàng chờ của cổng
        for s, d in socks.items():
            try:
                s.send(query(i, name))
                out[d]["sent"] += 1
            except OSError:
                out[d]["errors"] += 1
    got = {d: set() for d in dsts}
    deadline = time.time() + 60
    while time.time() < deadline and any(len(got[d]) + out[d]["errors"] < out[d]["sent"] for d in dsts):
        r, _, _ = select.select(list(socks), [], [], 1.0)
        for s in r:
            d = socks[s]
            try:
                data = s.recv(4096)
            except OSError:                                # ICMP unreachable (REJECT của cổng)
                out[d]["errors"] += 1
                continue
            qid = struct.unpack(">H", data[:2])[0]
            if qid not in got[d]:
                got[d].add(qid)
                rc = str(data[3] & 0x0F)
                out[d]["rcode"][rc] = out[d]["rcode"].get(rc, 0) + 1
    for d in dsts:
        out[d]["answered"] = len(got[d])
    print(json.dumps({"t0": t0, "t1": time.time(), "per_dst": out}))


if __name__ == "__main__":
    main()
