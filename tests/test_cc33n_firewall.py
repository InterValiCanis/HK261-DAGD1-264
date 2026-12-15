"""Bộ đọc DNS của cc_33n_firewall: lấy bản ghi A ở phần ANSWER, không lấy 4 byte cuối gói (lỗi lần kiểm 15/12 15:13: đọc ra chữ "lab")."""
import os
import re
import socket
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import cc_33n_firewall as F  # noqa: E402


def _parser():
    ns = {"socket": socket}
    exec(re.search(r"def a_records\(d\):.*?return out\n", F.PROBE, re.S).group(0), ns)
    return ns["a_records"]


def test_a_record_with_trailing_authority():
    enc = lambda n: b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"
    rr = lambda name, t, rd: name + struct.pack("!HHIH", t, 1, 60, len(rd)) + rd
    q = enc("store.example.lab") + b"\0\1\0\1"
    auth = rr(enc("example.lab"), 2, enc("ns1.example.lab"))
    for name in (b"\xc0\x0c", enc("store.example.lab")):
        msg = struct.pack("!6H", 1, 0x8180, 1, 1, 1, 0) + q + rr(name, 1, socket.inet_aton("10.10.0.237")) + auth
        assert msg[-4:] == b"lab\0" and _parser()(msg) == ["10.10.0.237"]
    assert _parser()(struct.pack("!6H", 1, 0x8183, 1, 0, 1, 0) + q + auth) == []


def test_never_removes_the_rule():
    src = open(F.__file__, encoding="utf-8").read()
    assert not re.search(r'"-(D|F|R|I|P)"|--delete|--flush', src)
