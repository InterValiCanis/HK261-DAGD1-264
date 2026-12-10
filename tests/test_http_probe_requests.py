"""http_probe / content_discovery: DUNG scheme+cong cua action, -nfs, va dung 1 request moi URL (dem bang access log)."""
import shutil, subprocess, time, uuid

import pytest

from reconf.schema import Action
from reconf.actions import http_probe
from reconf.actions.http_probe import target_url, run_http_probe, run_content_discovery

NGINX = "nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"


@pytest.fixture
def captured(monkeypatch):
    seen = []
    def fake(cmd, timeout_s, input=None):
        seen.append((cmd, input))
        return "", 1, "ok"
    monkeypatch.setattr(http_probe, "run_tool", fake)
    return seen


@pytest.mark.parametrize("scheme,port,url", [("http", 80, "http://h.example.lab"), ("http", 8080, "http://h.example.lab:8080"),
                                             ("https", 443, "https://h.example.lab"), ("https", 9443, "https://h.example.lab:9443")])
def test_target_url(scheme, port, url):
    assert target_url("h.example.lab", scheme, port) == url


def test_http_probe_passes_exact_scheme_port_and_nfs(captured):
    a = Action(name="http_probe", adapter="httpx", target="h.example.lab",
               params={"resolver": "10.10.0.53", "network": "range_net", "port": 8443, "scheme": "https"})
    run_http_probe(a)
    cmd = captured[0][0]
    assert "-nfs" in cmd and cmd[cmd.index("-u") + 1] == "https://h.example.lab:8443"
    assert cmd[cmd.index("-retries") + 1] == "0"


def test_content_discovery_urls_exact_and_nfs(captured):
    a = Action(name="content_discovery", adapter="httpx", target="h.example.lab",
               params={"resolver": "10.10.0.53", "network": "range_net", "wordlist": ["admin", "login"],
                       "port": 8080, "max_rounds": 1})
    run_content_discovery(a)
    cmd, stdin = captured[0]
    assert "-nfs" in cmd
    assert stdin.splitlines() == ["http://h.example.lab:8080/_recon_404_probe_zzq",
                                  "http://h.example.lab:8080/admin", "http://h.example.lab:8080/login"]


# ---------------------------------------------------------------- tich hop: nginx trong mang internal
def _docker_ok():
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


@pytest.fixture(scope="module")
def lab_nginx():
    if not _docker_ok():
        pytest.skip("docker khong san sang")
    tag = uuid.uuid4().hex[:8]
    net, name = f"probe_test_{tag}", f"probe_nginx_{tag}"
    subprocess.run(["docker", "network", "create", "--internal", "--subnet", "10.99.7.0/24", net], check=True,
                   capture_output=True)
    try:
        # access log ra file rieng (khong qua stdout) de dem chinh xac
        subprocess.run(["docker", "run", "-d", "--name", name, "--network", net, "--ip", "10.99.7.10", NGINX, "sh", "-c",
                        "rm -f /var/log/nginx/access.log && exec nginx -g 'daemon off;'"], check=True, capture_output=True)
        time.sleep(1.5)
        yield {"net": net, "name": name, "ip": "10.99.7.10"}
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        subprocess.run(["docker", "network", "rm", net], capture_output=True)


def _log_lines(name):
    out = subprocess.run(["docker", "exec", name, "sh", "-c", "cat /var/log/nginx/access.log 2>/dev/null"],
                         capture_output=True, text=True).stdout
    return [ln for ln in out.splitlines() if ln.strip()]


@pytest.mark.docker
@pytest.mark.serial
def test_http_probe_sends_exactly_one_request(lab_nginx):
    before = len(_log_lines(lab_nginx["name"]))
    a = Action(name="http_probe", adapter="httpx", target=lab_nginx["ip"], timeout_s=60,
               params={"resolver": "10.99.7.53", "network": lab_nginx["net"], "port": 80, "scheme": "http"})
    facts, cost, obs = run_http_probe(a)
    time.sleep(0.5)
    lines = _log_lines(lab_nginx["name"])[before:]
    assert cost.responses.get("2xx") == 1, cost.responses
    assert len(lines) == 1, lines
    assert '"GET / HTTP/1.1"' in lines[0]


@pytest.mark.docker
@pytest.mark.serial
def test_content_discovery_one_request_per_url(lab_nginx):
    before = len(_log_lines(lab_nginx["name"]))
    wl = ["index.html", "admin", "robots.txt"]
    a = Action(name="content_discovery", adapter="httpx", target=lab_nginx["ip"], timeout_s=120,
               params={"resolver": "10.99.7.53", "network": lab_nginx["net"], "wordlist": wl, "rate_per_min": 600})
    facts, cost, obs = run_content_discovery(a)
    time.sleep(0.5)
    lines = _log_lines(lab_nginx["name"])[before:]
    assert len(lines) == len(wl) + 1 == cost.requests, lines
    assert sorted(ln.split('"')[1].split()[1] for ln in lines) == sorted(["/_recon_404_probe_zzq"] + ["/" + w for w in wl])
