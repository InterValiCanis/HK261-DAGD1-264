"""Bo gia dinh Windows: hostenv (thu muc du lieu, chot dia, cong cu), sniffer tim bridge tren Linux native."""
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
from reconf.lib import hostenv as HE  # noqa: E402
import bridge_sniffer as BS  # noqa: E402

ROUTES = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
br-3f2a9c\t00000A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
br-77aa00\t00000A0A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
""".splitlines()


def test_find_bridge_linux_native_prefers_mask_then_br():
    assert BS.find_bridge("10.10.0.0", ROUTES, "255.255.255.0") == "br-3f2a9c"
    assert BS.find_bridge("10.10.0.0", ROUTES, "255.255.0.0") == "br-77aa00"
    assert BS.find_bridge("172.17.0.0", ROUTES) == "docker0"
    assert BS.find_bridge("10.99.0.0", ROUTES) is None


def test_importing_sniffer_has_no_side_effects():
    assert callable(BS.main) and not hasattr(BS, "s")


def test_data_dir_and_cache_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("RECON_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("RANGE_LAB_CACHE", raising=False)
    assert HE.data_dir() == str(tmp_path)
    assert HE.lab_cache() == os.path.join(str(tmp_path), "lab-cache").replace("\\", "/")
    monkeypatch.setenv("RANGE_LAB_CACHE", "/x/cache")
    assert HE.lab_cache() == "/x/cache"


def test_linux_defaults(monkeypatch):
    monkeypatch.setattr(HE, "IS_WIN", False)
    monkeypatch.delenv("RECON_DATA_DIR", raising=False)
    assert HE.data_dir() == os.path.expanduser("~/recon-data")
    assert HE.required_drive() is None
    monkeypatch.setattr(HE, "docker_root", lambda: "/var/lib/docker")
    assert set(HE.guard_paths()) == {"docker", "data", "repo"}


def test_free_guard_is_min_and_tolerates_missing_dirs(tmp_path):
    v = HE.free_guard_gb({"a": str(tmp_path / "khong" / "co"), "b": str(tmp_path)})
    assert v == HE.free_gb(str(tmp_path)) > 0


def test_machine_id_env(monkeypatch):
    monkeypatch.setenv("RECON_MACHINE_ID", "azure")
    assert HE.machine_id() == "azure"
    assert HE.profile()["machine_id"] == "azure"
