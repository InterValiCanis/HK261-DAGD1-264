"""Cach ly theo khe (P4 muc 4) - OFFLINE: khong docker. Hai khe cung luc khong dung nhau (ten, mang, subnet, IP,
thu muc, du an compose), khe 0 giu nguyen byte, anh xa IP dao nguoc duoc, lich song song fail-fast + cong RAM."""
import ipaddress, json, os, re, sys

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]
from reconf.lib.slot import Slot, slot_of, translate_manifest  # noqa: E402
from reconf.lib import runner as RN  # noqa: E402
from v2 import generate as gen  # noqa: E402
import p4_parallel as PP  # noqa: E402

DEV = [(t, s) for t in ("t01", "t02", "t03", "t04") for s in (1, 2)]
SLOT0_RX = re.compile(r"\bv2_[a-z]|\b10\.1[01]\.\d+\.\d+|\brange_(net|backend|ids|zeek)\b(?!_s)")


def test_slot0_equals_legacy_names_and_ips():
    s = Slot(0)
    assert (s.c("attacker"), s.net, s.backend, s.ids, s.zeek) == ("v2_attacker", "range_net", "range_backend",
                                                                    "range_ids", "range_zeek")
    assert (s.front_subnet, s.backend_subnet) == ("10.10.0.0/16", "10.11.0.0/24")
    assert {r: s.role_ip(r) for r in ("attacker", "oracle", "prober", "health", "sink")} == {
        "attacker": "10.10.250.5", "oracle": "10.10.250.6", "prober": "10.10.250.7", "health": "10.10.250.8",
        "sink": "10.10.250.9"}
    RN.configure(0)
    assert (RN.ATTACKER, RN.ATTACKER_IP, RN.HEALTH_IP, RN.SINK_IP, RN.DNS_CONTAINER, RN.NETWORK) == (
        "v2_attacker", "10.10.250.5", "10.10.250.8", "10.10.250.9", "v2_dns", "range_net")


def test_runner_configure_slot_moves_every_tool_name_and_filter():
    try:
        RN.configure(2)
        assert RN.ATTACKER == "v2s2_attacker" and RN.ATTACKER_IP == "10.30.250.5" and RN.NETWORK == "range_net_s2"
        assert RN.source_role("10.30.250.8") == "health" and RN.source_role("10.10.250.8") == "other"
        line = json.dumps({"ClientHost": "10.30.250.5"})
        health = json.dumps({"ClientHost": "10.30.250.8"})
        assert RN.count_policy_http([line, health, json.dumps({"ClientHost": "10.10.250.5"})]) == 1
    finally:
        RN.configure(0)


@pytest.mark.parametrize("t,s", DEV)
def test_translate_roundtrip_and_no_slot0_leak(t, s):
    m = gen.resolve(t, s)
    for k in (1, 2):
        ms = translate_manifest(m, Slot(k))
        assert slot_of(ms).k == k
        body = {x: y for x, y in ms.items() if x != "slot"}
        txt = json.dumps(body)
        assert not SLOT0_RX.search(txt), SLOT0_RX.search(txt).group(0)
        back = json.loads(Slot(k).unmap_ip(txt).replace(f"v2s{k}_", "v2_").replace(f"_s{k}\"", "\""))
        assert back == m
    assert translate_manifest(m, Slot(0)) == {**m, "slot": Slot(0).info()}


def _compose(d):
    return yaml.safe_load(open(os.path.join(d, "docker-compose.yml"), encoding="utf-8"))


@pytest.fixture(scope="module")
def two_slots(tmp_path_factory):
    """Topology nho nhat (it container nhat) dung o khe 1 va 2 cung luc + t01-s1 khe 0."""
    small = min(DEV, key=lambda p: len(gen.resolve(*p)["hosts"]) + len(gen.resolve(*p)["sidecars"]))
    out = {}
    for k in (1, 2):
        d = str(tmp_path_factory.mktemp(f"k{k}"))
        out[k] = gen.build(*small, out=d, certs=False, et_open=False, slot=k, mode="ceiling")
    return small, out


def test_two_slots_disjoint(two_slots):
    small, out = two_slots
    docs = {k: _compose(o) for k, (o, m, h) in out.items()}
    names = {k: {s["container_name"] for s in d["services"].values()} for k, d in docs.items()}
    assert not names[1] & names[2]
    assert all(n.startswith(("v2s1_", "range_zeek_s1")) for n in names[1])
    assert all(n.startswith(("v2s2_", "range_zeek_s2")) for n in names[2])
    nets = {k: set(d["networks"]) for k, d in docs.items()}
    assert not nets[1] & nets[2]
    subs = {k: [ipaddress.ip_network(n["ipam"]["config"][0]["subnet"]) for n in d["networks"].values()]
            for k, d in docs.items()}
    assert not any(a.overlaps(b) for a in subs[1] for b in subs[2])
    base = [ipaddress.ip_network("10.10.0.0/16"), ipaddress.ip_network("10.11.0.0/24")]
    assert not any(a.overlaps(b) for k in (1, 2) for a in subs[k] for b in base)
    assert docs[1]["name"] != docs[2]["name"]
    for d in docs.values():
        assert all(n["internal"] is True for n in d["networks"].values())
        assert not any("ports" in s for s in d["services"].values())          # khong publish cong
    # IP moi service nam trong subnet cua khe minh
    for k, d in docs.items():
        for s in d["services"].values():
            for net in (s.get("networks") or {}).values():
                ip = ipaddress.ip_address(net["ipv4_address"])
                assert any(ip in n for n in subs[k])
    # logic giong nhau: cung hash manifest logic
    assert out[1][2] == out[2][2] == gen.manifest_hash(gen.resolve(*small))


def test_slot_build_has_no_slot0_names_anywhere(two_slots):
    _, out = two_slots
    for k, (o, m, h) in out.items():
        for dp, _, fs in os.walk(o):
            for f in fs:
                if f == "resolved_manifest.json" or f.endswith((".rules", ".key", ".crt")):
                    continue
                txt = open(os.path.join(dp, f), encoding="utf-8", errors="replace").read()
                hit = SLOT0_RX.search(txt)
                assert not hit, (f, hit.group(0))


def test_ceiling_mode_sensors(two_slots):
    small, out = two_slots
    for k, (o, m, h) in out.items():
        svcs = _compose(o)["services"]
        assert "ids" not in svcs                                   # Suricata tat
        assert ("zeek" in svcs) == gen.needs_zeek(gen.resolve(*small))
        assert m["slot"]["sensors"] == {"suricata": False, "zeek": gen.needs_zeek(gen.resolve(*small))}
    assert gen.sensors_for(gen.resolve("t03", 1), "full") == {"suricata": True, "zeek": True}
    with pytest.raises(ValueError):
        gen.sensors_for(gen.resolve("t03", 1), "nope")


def test_slot0_full_build_is_byte_identical_to_logical(tmp_path):
    o, m, h = gen.build("t01", 1, out=str(tmp_path / "b"), certs=False, et_open=False)
    assert open(os.path.join(o, "resolved_manifest.json"), "rb").read() == gen.manifest_bytes(gen.resolve("t01", 1))
    assert "slot" not in m and h == gen.manifest_hash(m)
    d = _compose(o)
    assert set(d["networks"]) == {"range_net", "range_backend"} and d["name"] == "range-v2-t01-s1"


def test_paths_per_slot():
    assert Slot(0).build_dir("B", "t01-s1") == "B/t01-s1" and Slot(2).build_dir("B", "t01-s1") == "B/t01-s1@s2"
    assert Slot(0).export_dir("E", "t01-s1") == "E/t01-s1" and Slot(1).export_dir("E", "t01-s1") == "E/slots/s1/t01-s1"
    with pytest.raises(ValueError):
        Slot(10)


# ---------------------------------------------------------------- lich song song (khong docker)
class Clock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def _sim(jobs, slots, durations, rcs=None, gate=None):
    """Mo phong: moi run ket thuc sau durations[v] giay voi rc rcs[v]."""
    clk, launched = Clock(), []
    rcs = rcs or {}

    def launch(v, k):
        launched.append((v, k, clk.t))
        return {"v": v, "end": clk.t + durations[v]}

    def poll(h):
        return rcs.get(h["v"], 0) if clk.t >= h["end"] else None

    tl, stopped = PP.schedule(jobs, slots, launch, poll, gate or (lambda: (True, "", {})), sleep=clk.sleep,
                              now=clk.now, log=lambda *_: None)
    return tl, stopped, launched


def test_schedule_runs_two_at_a_time_and_pins_control_slot():
    jobs = [("a", None), ("b", None), ("c", None), ("ctl", 2)]
    tl, stopped, launched = _sim(jobs, [1, 2], {"a": 100, "b": 30, "c": 30, "ctl": 30})
    assert stopped is None and {x["variant"] for x in tl} == {"a", "b", "c", "ctl"}
    assert next(k for v, k, _ in launched if v == "ctl") == 2
    # khong bao gio qua 2 run cung luc, va khong 2 run cung khe
    for v, k, t in launched:
        live = [x for x in tl if x["start_s"] <= t < x["end_s"]]
        assert len(live) <= 2 and len({x["slot"] for x in live}) == len(live)


def test_schedule_fail_fast_lets_running_finish_but_launches_nothing_new():
    jobs = [("a", None), ("b", None), ("c", None), ("d", None)]
    tl, stopped, launched = _sim(jobs, [1, 2], {"a": 20, "b": 200, "c": 30, "d": 30}, rcs={"a": 1})
    assert stopped.startswith("FAIL-FAST")
    assert [v for v, _, _ in launched] == ["a", "b"]                 # c, d khong khoi dong
    assert {x["variant"]: x["rc"] for x in tl} == {"a": 1, "b": 0}   # b chay xong


def test_schedule_ram_gate_waits_then_disk_gate_stops():
    calls = {"n": 0}

    def gate():
        calls["n"] += 1
        return (False, "CHO: RAM trong win=1.2 GB < 1.5", {}) if calls["n"] < 4 else (True, "", {})
    tl, stopped, launched = _sim([("a", None)], [1], {"a": 10}, gate=gate)
    assert stopped is None and launched[0][2] >= 3 * PP.POLL_S        # cho cong RAM roi moi khoi dong
    tl, stopped, launched = _sim([("a", None), ("b", None)], [1], {"a": 10, "b": 10},
                                 gate=lambda: (False, "DUNG: C: con 5 GB < 6.06", {}))
    assert stopped.startswith("DUNG") and not launched


def test_gates_thresholds():
    ok, why, _ = PP.gates(2, probe={"win": lambda: 4.0, "vm": lambda: 3.0, "C": lambda: 40, "D": lambda: 17})
    assert ok
    ok, why, _ = PP.gates(2, probe={"win": lambda: 1.4, "vm": lambda: 3.0, "C": lambda: 40, "D": lambda: 17})
    assert not ok and why.startswith("CHO")
    ok, why, _ = PP.gates(2, probe={"win": lambda: 4.0, "vm": lambda: 3.0, "C": lambda: 6.1, "D": lambda: 17})
    assert not ok and why.startswith("DUNG: C")                     # 6 + 2*65MB = 6.127 GB


def test_control_check_maps_ips_back(tmp_path, monkeypatch):
    monkeypatch.setattr(PP, "EXP", str(tmp_path))
    canary = [{"type": "ip", "value": "10.10.0.237"}, {"type": "endpoint", "value": "http://10.10.0.53:80/x"},
              {"type": "domain_dns", "value": "shop.example.lab"}]
    ctl = [{"type": "ip", "value": "10.30.0.237"}, {"type": "endpoint", "value": "http://10.30.0.53:80/x"},
           {"type": "domain_dns", "value": "shop.example.lab"}]
    os.makedirs(tmp_path / "t01-s1")
    os.makedirs(tmp_path / "slots" / "s2" / "t01-s1")
    json.dump(canary, open(tmp_path / "t01-s1" / "attacker_facts.json", "w"))
    json.dump(ctl, open(tmp_path / "slots" / "s2" / "t01-s1" / "attacker_facts.json", "w"))
    assert PP.control_check("t01-s1", 2)["equal"] is True
    json.dump(ctl[:2], open(tmp_path / "slots" / "s2" / "t01-s1" / "attacker_facts.json", "w"))
    r = PP.control_check("t01-s1", 2)
    assert r["equal"] is False and r["only_canary"] == [["domain_dns", "shop.example.lab"]]


def test_p4_run_cli_parses_slot_and_mode(monkeypatch):
    import p4_run
    seen = {}

    def fake_batch(pairs, mode, prefix=False, fail_fast=True, run_mode="full"):
        seen.update(pairs=pairs, mode=mode, run_mode=run_mode, slot=p4_run.SLOT.k, path=p4_run.variants_path())
        return 0, []
    monkeypatch.setattr(p4_run, "run_batch", fake_batch)
    monkeypatch.setattr(sys, "argv", ["p4_run.py", "lib", "t02:1", "--slot", "2", "--mode", "ceiling"])
    try:
        with pytest.raises(SystemExit):
            p4_run.main()
    finally:
        p4_run.configure_slot(0)
    assert seen["pairs"] == [("t02", 1)] and seen["run_mode"] == "ceiling" and seen["slot"] == 2
    assert seen["path"].replace(os.sep, "/").endswith("exports/p4/slots/s2/variants.json")
    assert RN.ATTACKER == "v2_attacker"
