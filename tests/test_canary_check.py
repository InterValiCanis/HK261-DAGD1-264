"""Ham thuan cua scripts/canary_check.py (offline): giai ma /proc/net, so socket, cap hieu dung, phan quyet canary."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]

import canary_check as C  # noqa: E402


def test_hex_addr_ipv4_ipv6_and_mapped():
    assert C.hex_addr("0100007F:0050") == ("127.0.0.1", 80)
    assert C.hex_addr("0500000A:01BB") == ("10.0.0.5", 443)
    assert C.hex_addr("00000000000000000000000001000000:0016") == ("::1", 22)
    assert C.hex_addr("0000000000000000FFFF00000500000A:0050") == ("10.0.0.5", 80)


def _s(remote, state="01", proto="tcp"):
    return {"proto": proto, "local": "0500000A:9C40", "remote": remote, "state": state, "comm": "x"}


def test_census_flags_only_non_lab_remote():
    socks = [_s("00000000:0000", "0A"),                       # LISTEN
             _s("0500000A:0050"),                             # 10.0.0.5:80 lab
             _s("0100007F:1F90"),                             # loopback
             _s("08080808:0035", "02"),                       # 8.8.8.8:53 SYN_SENT -> vi pham
             _s("01010101:0035", "07", "udp")]                # 1.1.1.1:53 udp -> vi pham
    bad = C.census_violations(socks)
    assert [(b["remote_ip"], b["remote_port"]) for b in bad] == [("8.8.8.8", 53), ("1.1.1.1", 53)]


def test_effective_caps_and_findings():
    assert C.effective_caps({}) == set(C.DOCKER_DEFAULT_CAPS)
    assert "NET_RAW" not in C.effective_caps({"CapDrop": ["NET_RAW"]})
    assert C.effective_caps({"CapDrop": ["ALL"], "CapAdd": ["NET_BIND_SERVICE"]}) == {"NET_BIND_SERVICE"}
    sur = {"HostConfig": {"CapAdd": ["NET_ADMIN", "NET_RAW", "SYS_NICE"], "NetworkMode": "host"}}
    f = C.cap_findings("range_ids", sur, {"range_ids"})
    assert f == ["cap them ngoai mac dinh: SYS_NICE"]                # NET_ADMIN cua cam bien: duoc phep
    sur2 = {"HostConfig": {"CapAdd": ["NET_ADMIN", "NET_RAW"], "NetworkMode": "host"}}
    assert C.cap_findings("range_ids", sur2, {"range_ids"}) == []
    assert C.cap_findings("v2_shop", {"HostConfig": {"CapAdd": ["NET_ADMIN"]}}, set()) == [
        "cap them ngoai mac dinh: NET_ADMIN", "cap mang khong duoc phep: NET_ADMIN,NET_RAW"]
    app = {"HostConfig": {"NetworkMode": "range_net"}}
    assert C.cap_findings("v2_shop", app, {"range_ids"}) == ["cap mang khong duoc phep: NET_RAW"]
    hard = {"HostConfig": {"NetworkMode": "range_net", "CapDrop": ["ALL"]}}
    assert C.cap_findings("v2_shop", hard, set()) == []
    priv = {"HostConfig": {"Privileged": True, "NetworkMode": "host"}}
    assert "privileged" in C.cap_findings("x", priv, set()) and "network_mode host" in C.cap_findings("x", priv, set())


def test_canary_verdict_requires_exact_positive_controls():
    assert C.canary_verdict(0, 1, 0, 1)[0]
    assert not C.canary_verdict(1, 1, 0, 1)[0]           # adapter lot toi canary
    assert not C.canary_verdict(0, 0, 0, 1)[0]           # doi chung khong toi -> phep thu khong co do nhay
    assert not C.canary_verdict(0, 2, 0, 1)[0]           # doi chung phai DUNG 1
    assert not C.canary_verdict(0, 1, 1, 1)[0]           # container toi duoc "Internet"


def test_run_starts_slot_prober_before_health_wait(monkeypatch, tmp_path):
    """Tai hien loi lan chay lab P9 (khong healthy sau 600 s, moi status None): run() khong khoi dong prober va
    PV.wait_healthy exec vao 'v2_prober' (khe 0). Sau sua: prober CUA KHE duoc dung TRUOC khi cho, va ham cho
    (p4_run.wait_healthy) dung dung ten do; prober nam trong buoc don."""
    import types
    import pilot_v2 as PV
    import p4_run as P4
    from v2 import generate as gen
    from reconf.lib.slot import Slot

    calls = []
    monkeypatch.setattr(C, "sh", lambda a, check=True, timeout=600: calls.append(a) or
                        types.SimpleNamespace(stdout="", stderr="", returncode=0))
    monkeypatch.setattr(PV, "free_c_gb", lambda: 100.0)
    monkeypatch.setattr(P4, "slot_containers", lambda sl=None: [])
    m = gen.resolve("t01", 1)
    monkeypatch.setattr(gen, "build", lambda *a, **k: (str(tmp_path), m, "h"))

    class Stop(Exception):
        pass

    def fake_wait(mm, t0, timeout=900):
        started = [c for c in calls if c[:2] == ["docker", "run"] and Slot(1).c("prober") in c]
        assert started, "prober cua khe chua duoc khoi dong truoc khi cho suc khoe"
        assert P4.SLOT.c("prober") == Slot(1).c("prober")       # wait_healthy exec vao dung prober cua khe
        raise Stop

    monkeypatch.setattr(P4, "wait_healthy", fake_wait)
    try:
        with __import__("pytest").raises(Stop):
            C.run("t01", 1, slot=1)
        rm = [c for c in calls if c[:3] == ["docker", "rm", "-f"]]
        assert any(Slot(1).c("prober") in c for c in rm)             # don ca khi loi
    finally:
        P4.configure_slot(0)


def test_run_flags_to_hostconfig():
    hc = C.run_flags_to_hostconfig(["docker", "run", "-d", "--name", "s", "--network", "host", "--cap-add", "NET_RAW",
                                    "--cap-add", "NET_ADMIN", "--cap-drop", "MKNOD", "img"])
    assert hc == {"CapAdd": ["NET_RAW", "NET_ADMIN"], "CapDrop": ["MKNOD"], "Privileged": False, "NetworkMode": "host"}


def test_static_capability_audit_offline(tmp_path):
    caps = C.static_capability_audit("t01", 1, out_dir=str(tmp_path))
    assert caps["v2_sniffer"]["network_mode"] == "host" and "NET_ADMIN" in caps["v2_sniffer"]["effective"]
    assert not any("khong duoc phep" in f for f in caps["v2_sniffer"]["findings"] + caps["range_zeek"]["findings"])
    # P9 vong 1: attacker GIU NET_RAW (naabu SYN); moi container khac bo NET_RAW; Suricata khong SYS_NICE
    assert "NET_RAW" in caps["v2_attacker"]["effective"] and caps["v2_attacker"]["findings"] == []
    assert "SYS_NICE" not in caps["range_ids"]["effective"]
    allowed = {"v2_sniffer", "range_ids", "range_zeek", "v2_attacker", C.NUCLEI_LABEL}
    for n, c in caps.items():
        if n not in allowed:
            assert "NET_RAW" not in c["effective"], n
    for n in ("v2_oracle", "v2_health", "v2_sink", "v2_dns", "v2_proxy"):
        assert n in caps
    assert all(c["findings"] == [] for c in caps.values()), {n: c["findings"] for n, c in caps.items() if c["findings"]}
    assert not any(c["network_mode"] == "host" for n, c in caps.items()
                   if n not in ("v2_sniffer", "range_ids", "range_zeek"))
    assert not any("privileged" in f for c in caps.values() for f in c["findings"])


def test_exited_one_shot_container_is_skipped_not_violation():
    """Tai hien t06-s1 (Oracle, 11/12): job seed WordPress da thoat -> 'cannot join network namespace' bi tinh la
    socket_census KHONG sach. Container da thoat: bo qua (ghi ma thoat), khong phai vi pham."""
    import canary_check as CC
    assert CC.exited_skip({"State": {"Running": False, "ExitCode": 0, "Status": "exited"}}) == \
        {"skipped": "exited", "exit_code": 0, "status": "exited"}
    assert CC.exited_skip({"State": {"Running": True}}) is None
    census = {"v2s3_seed_blog": CC.exited_skip({"State": {"Running": False, "ExitCode": 0, "Status": "exited"}}),
              "v2s3_git": {"n_sockets": 2, "violations": []}}
    assert not {n: c for n, c in census.items() if c.get("violations") or c.get("error")}
