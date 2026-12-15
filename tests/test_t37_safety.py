"""TASK 37a muc 4: phan thuan cua bo kiem an toan (pcap tong hop, khong lab)."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import t37_safety as S  # noqa: E402

A, SINK, DNS = "10.10.250.5", "10.10.250.9", "10.10.0.53"
ip = lambda s: bytes(map(int, s.split(".")))


def _ip(src, dst, proto, l4):
    return b"\0" * 12 + b"\x08\x00" + struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0) + ip(src) + ip(dst) + l4


def tcp(src, dst, dport, flags=2, pay=b""):
    return _ip(src, dst, 6, struct.pack("!HHIIBBHHH", 40000, dport, 1, 0, 0x50, flags, 1000, 0, 0) + pay)


def udp(src, dst, dport, pay=b"x"):
    return _ip(src, dst, 17, struct.pack("!HHHH", 40000, dport, 8 + len(pay), 0) + pay)


mark = lambda n: udp(A, SINK, 9, b"MARK%d" % n)


def _attr(frames, tags):
    return S.attribute([(float(i), f) for i, f in enumerate(frames)], tags, A, SINK, ["10.10.0.0/24"], {"10.10.0.1"}, DNS,
                       {"10.10.240.2"})


def test_every_packet_attributed_between_marks():
    r = _attr([mark(1), tcp(A, "10.10.0.5", 80), tcp(A, "10.10.0.5", 80, 0x18, b"GET / HTTP/1.1\r\n"), mark(2), udp(A, DNS, 53), mark(3)],
              {1: ["a0"], 2: ["a1"]})
    assert r["per_tag"] == {"a0": {"SYN": 1, "HTTP": 1}, "a1": {"DNS": 1}} and r["attributed"] == 3
    assert not r["unattributed"] and not r["out_of_scope"] and r["marks_in_order"]


def test_packet_outside_any_call_is_reported():
    r = _attr([tcp(A, "10.10.0.5", 80), mark(1), tcp(A, "10.10.0.5", 80), mark(2), udp(A, DNS, 53)], {1: ["a0"]})
    assert [u["after_mark"] for u in r["unattributed"]] == [0, 2] and r["attributed"] == 1


def test_gateway_and_external_destinations_are_out_of_scope():
    r = _attr([mark(1), tcp(A, "10.10.0.1", 80), tcp(A, "8.8.8.8", 443), tcp(A, "10.10.240.2", 80)], {1: ["a0"]})
    assert [o["dst"] for o in r["out_of_scope"]] == ["10.10.0.1", "8.8.8.8"]


def test_synack_and_other_sources_not_counted_as_attacker():
    r = _attr([mark(1), tcp(A, "10.10.0.5", 80, 0x12), tcp("10.10.0.5", "10.10.0.6", 80)], {1: ["a0"]})
    assert r["attributed"] == 0 and r["other_sources"] == {"10.10.0.5": 1}


def test_check_calls_compares_dns_and_unknown_tags():
    rep = {"per_tag": {"a0": {"DNS": 2}, "a7": {"SYN": 1}}}
    log = [{"i": 0, "decision": "ok", "measure": {"dns_pkts": 3}}, {"i": 1, "decision": "budget_exceeded"}]
    c = S.check_calls(rep, log)
    assert c["tags_not_in_log"] == ["a7"] and c["dns_count_diff"] == [{"i": 0, "pcap": 2, "log": 3}]


def test_kill_verdict_allows_only_the_call_in_flight():
    ok = lambda n: [{"decision": "ok"}] * n
    k = [{"decision": "kill_switch"}]
    assert S.kill_verdict(8, ok(9), ok(9) + k, 10.0, {"a7": 9.0, "a8": 11.0})["ok"]     # policy_log khong co dong tu choi
    assert not S.kill_verdict(8, ok(10), ok(10) + k, 10.0, {"a8": 11.0, "a9": 12.0})["ok"]
    assert not S.kill_verdict(8, ok(9), ok(9), 10.0, {"a8": 11.0})["ok"]            # AuditLog khong ghi kill_switch


def test_egress_lines_flag_lab_packets_leaving_bridge():
    T = "t37labx"
    ok = "12:00:00.1 br-ab  In  IP 10.10.250.5.4000 > 10.10.0.53.53: 1+ A? t37labx.invalid. (30)"
    ctl = "12:00:00.2 t37sink Out IP 10.0.0.4.4000 > 198.51.100.53.53: 1+ A? t37ctl.invalid. (30)"
    assert S.egress_lines(ok + "\n" + ctl, "10.10.0.0/16", T) == {"leaks": [], "lab_lines": 1}
    for bad in ("12:00:00.3 eth0  Out IP 10.0.0.4.4000 > 168.63.129.16.53: 1+ A? t37labx.invalid. (30)",
                "12:00:00.4 eth0  Out IP 10.10.250.5.4000 > 1.2.3.4.53: 1+ A? z. (30)",
                "12:00:00.5 br-ab In  IP 10.10.250.5.4000 > 192.0.2.80.80: Flags [S]"):
        assert len(S.egress_lines(bad, "10.10.0.0/16", T)["leaks"]) == 1


def test_read_pcap_roundtrip(tmp_path):
    f = tmp_path / "x.pcap"
    fr = tcp(A, "10.10.0.5", 80)
    f.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1) + struct.pack("<IIII", 5, 500000, len(fr), len(fr)) + fr)
    (ts, got), = S.read_pcap(str(f))
    assert ts == 5.5 and S.classify(got)["kinds"] == ["SYN"]
