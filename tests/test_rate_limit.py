"""Tran toc do ROE R (P4 quyet dinh A) - OFFLINE.
  - worker: token bucket dung luong 1 -> trong MOI cua so 1 s co <= R+1 don vi (HTTP, DNS, probe cong); log toc do;
  - Gateway: chinh sach dat R' > R (hoac khong khai bao) bi tu choi; R' < R duoc phep (cham hon);
  - run_policy: mac dinh R = L.RATE_LIMIT, truyen xuong spec; R nam trong cau hinh thu vien da bam;
  - do toc do thuc phia mang tu dong bat goi co dau thoi gian; Nuclei nhan -rl R."""
import http.server, json, os, sys, threading, time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts")]
import attack_worker as W  # noqa: E402
from reconf.gateway.gateway import Gateway  # noqa: E402
from reconf.schema import Action  # noqa: E402
from reconf.lib import library as L, runner as RN  # noqa: E402


def max_in_window(ts, w=1.0):
    ts, best, j = sorted(ts), 0, 0
    for i, t in enumerate(ts):
        while ts[j] <= t - w:
            j += 1
        best = max(best, i - j + 1)
    return best


class FakeClock:
    def __init__(self):
        self.t = 100.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def test_roe_rate_is_40_and_hashed_into_library_config():
    assert L.RATE_LIMIT == 40
    cfg = L.library_config()
    assert cfg["rate_limit"] == 40
    h0 = L.library_config_sha256()
    old = L.RATE_LIMIT
    try:
        L.RATE_LIMIT = 41
        assert L.library_config_sha256() != h0               # doi R -> doi bam cau hinh
    finally:
        L.RATE_LIMIT = old


@pytest.mark.parametrize("rate", [40, 10, 3])
def test_meter_every_1s_window_at_most_r_plus_1(rate):
    clk = FakeClock()
    m = W.Meter(10 ** 6, rate, clock=clk.now, sleep=clk.sleep)
    for _ in range(rate * 7 + 5):
        m.take()
    assert max_in_window(m.stamps) <= rate + 1
    assert m.rate_stats()["max_1s"] <= rate + 1 and m.rate_stats()["limit"] == rate
    # dai han dung R/s (khong cham hon can thiet)
    span = m.stamps[-1] - m.stamps[0]
    assert abs(span - (len(m.stamps) - 1) / rate) < 1e-6


def test_meter_idle_gap_does_not_bank_tokens():
    """Nghi lau roi gui lai: dung luong 1 -> khong 'don' token, van <= R+1 / 1 s."""
    clk = FakeClock()
    m = W.Meter(10 ** 6, 40, clock=clk.now, sleep=clk.sleep)
    for _ in range(50):
        m.take()
    clk.sleep(30)
    for _ in range(200):
        m.take()
    assert max_in_window(m.stamps) <= 41


def test_meter_without_rate_is_unthrottled_and_cap_still_holds():
    clk = FakeClock()
    m = W.Meter(5, None, clock=clk.now, sleep=clk.sleep)
    for _ in range(5):
        m.take()
    with pytest.raises(W.Cap):
        m.take()
    assert m.sent == 5 and clk.t == 100.0


class Srv:
    def __init__(self):
        self.ts, self.lock = [], threading.Lock()
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with outer.lock:
                    outer.ts.append(time.monotonic())
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


def test_worker_http_real_server_side_rate_at_most_r_plus_1(tmp_path):
    """Do PHIA SERVER (dau thoi gian khi nhan request): <= R+1 moi cua so 1 s; ket qua worker co log toc do."""
    s = Srv()
    try:
        spec = {"kind": "http", "cap": 70, "rate": 20, "requests": [
            {"rid": f"/p{i}", "scheme": "http", "connect": "127.0.0.1", "port": s.port, "path": f"/p{i}"}
            for i in range(70)]}
        sp, rp = tmp_path / "s.json", tmp_path / "r.json"
        json.dump(spec, open(sp, "w"))
        old = sys.argv
        sys.argv = ["attack_worker.py", str(sp), str(rp)]
        try:
            W.main()
        finally:
            sys.argv = old
        r = json.load(open(rp))
        assert r["sent"] == 70 and len(s.ts) == 70
        assert max_in_window(s.ts) <= 21
        assert r["rate"]["limit"] == 20 and r["rate"]["max_1s"] <= 21 and r["rate"]["seconds"] >= 3
    finally:
        s.httpd.shutdown()


def test_dns_and_ports_go_through_bucket(monkeypatch):
    clk = FakeClock()
    monkeypatch.setattr(W, "dns_query", lambda *a, **k: {"rcode": 0})
    m = W.Meter(1000, 10, clock=clk.now, sleep=clk.sleep)
    W.do_dns({"server": "x", "queries": [{"name": f"n{i}"} for i in range(40)]}, m)
    assert len(m.stamps) == 40 and max_in_window(m.stamps) <= 11


def _act(rate="missing"):
    p = {"c_max": 1}
    if rate != "missing":
        p["rate"] = rate
    return Action(name="tech_fingerprint", adapter="lib", target="a.example.lab", params=p)


def test_gateway_rejects_rate_above_roe_or_missing(monkeypatch):
    import reconf.gateway.gateway as G
    monkeypatch.setattr(G, "cost_bound", lambda a: {"requests": 1})
    gw = Gateway(["example.lab"], ["10.10.0.0/24"], budget={"requests": 100}, rate_limit=40)
    assert gw.authorize(_act(40)).allow
    assert gw.authorize(_act(25)).allow                       # cham hon R: duoc
    for bad in (41, 1000, None, 0, -5, "40", True, "missing"):
        d = gw.authorize(_act(bad))
        assert not d.allow and d.reason == "rate_exceeds_roe", bad
    assert Gateway(["example.lab"], ["10.10.0.0/24"]).authorize(_act("missing")).allow   # khong ROE toc do: nhu cu


class StubLab:
    build = "."
    passive = {}


def test_run_policy_passes_rate_and_policy_cannot_exceed_roe(monkeypatch, tmp_path):
    seen = []

    def fake_exec(lab, state, a, t, p, gw, i):
        seen.append(p["rate"])
        state.done.add((a, t))
        return {"i": i, "action": a, "target": t, "decision": "ok"}
    monkeypatch.setattr(RN, "execute", fake_exec)
    monkeypatch.setattr(L, "targets", lambda st, a: ["example.lab"] if a == "ct_log_query" else [])
    m = {"roe": {"allow_domains": ["example.lab"], "allow_cidrs": ["10.10.0.0/24"],
                 "passive_sources": ["ct.passive.lab"]},
         "passive_sources": [{"kind": "ct", "fqdn": "ct.passive.lab"}]}
    lab = StubLab()
    lab.build = str(tmp_path)
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    log, spent, stop = RN.run_policy(lab, st, m, 10 ** 9, "fixed", only={"ct_log_query"})
    assert seen and set(seen) == {L.RATE_LIMIT} and stop is None   # mac dinh = R
    seen.clear()
    st = L.State("example.lab", "10.10.0.53", ["10.10.0.0/24"])
    log, spent, stop = RN.run_policy(lab, st, m, 10 ** 9, "fixed", only={"ct_log_query"}, rate=80)
    assert seen == [] and stop == "rate_exceeds_roe"           # chinh sach dat R' > R: Gateway tu choi


def test_net_rate_from_timestamped_sniffer_events():
    ev = [f"S 10.10.0.5 80 {4000 + i} {100 + i / 40:.3f}" for i in range(80)]          # 40/s
    ev += [f"H 10.10.0.5 80 {100 + i / 40:.3f}" for i in range(80)]
    ev += ["M 3", "# iface br-x"]
    assert RN.rate_max_1s(ev) in (40, 41)
    burst = [f"D 10.10.0.53 {200 + i / 1000:.3f}" for i in range(100)]                 # 100 trong 0.1 s
    assert RN.rate_max_1s(burst) == 100
    assert RN.rate_max_1s(["S 10.10.0.5 80 4000"]) is None                              # dinh dang cu


def test_nuclei_command_carries_rate_flag(monkeypatch, tmp_path):
    cmds = []

    class R:
        stdout, stderr, returncode = "", "", 0
    monkeypatch.setattr(RN, "sh", lambda a, **k: cmds.append(a) or R())
    lab = RN.Lab.__new__(RN.Lab)
    lab.work = str(tmp_path)

    class S:
        def resolved(self):
            return {}
    lab.nuclei({"group": "tech", "url": "http://a.example.lab:80", "rate": 40}, S(), "a1")
    c = cmds[0]
    # vong 2 (TASK 14): -rl = (R - 2) // 2 = 19, payload tuan tu -pc 1
    assert c[c.index("-rl") + 1] == "19" and c[c.index("-c") + 1] == "1" and c[c.index("-pc") + 1] == "1"
