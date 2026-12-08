"""Bo sinh v2: tinh tat dinh theo seed, tuy chon chi lay tu catalog, ROE passive_sources."""
import ipaddress
import json

import pytest

from v2 import generate as g

TEMPLATES = ["t01", "t02", "t03"]


@pytest.mark.parametrize("tid", TEMPLATES)
def test_same_seed_same_manifest_hash(tid):
    assert g.manifest_hash(g.resolve(tid, 1)) == g.manifest_hash(g.resolve(tid, 1))


@pytest.mark.parametrize("tid", TEMPLATES)
def test_different_seed_different_manifest(tid):
    hashes = {g.manifest_hash(g.resolve(tid, s)) for s in (1, 2, 3)}
    assert len(hashes) == 3


def test_build_writes_identical_manifest(tmp_path):
    _, _, h1 = g.build("t01", 7, out=str(tmp_path / "a"), certs=False, et_open=False)
    _, _, h2 = g.build("t01", 7, out=str(tmp_path / "b"), certs=False, et_open=False)
    a = (tmp_path / "a" / "resolved_manifest.json").read_bytes()
    assert h1 == h2 and a == (tmp_path / "b" / "resolved_manifest.json").read_bytes()
    sec = json.loads((tmp_path / "a" / "secrets.json").read_text())
    for v in sec.values():
        assert v not in a.decode()


@pytest.mark.parametrize("tid", TEMPLATES)
@pytest.mark.parametrize("seed", [1, 2])
def test_manifest_invariants(tid, seed):
    m = g.resolve(tid, seed)
    tnet = ipaddress.ip_network(m["network"]["target_cidr"])
    names = [r["name"] for r in m["dns"]["records"]]
    assert len(names) == len(set(names))
    assert all(n.endswith("." + m["domain"]) for n in names)
    ips = [m["proxy"]["ip"]] + [h["ip"] for h in m["hosts"]] + [s["ip"] for s in m["sidecars"]]
    assert len(ips) == len(set(ips)) and all(ipaddress.ip_address(i) in tnet for i in ips)
    assert m["network"]["internal"] is True
    # nguon thu dong nam NGOAI pham vi chu dong
    assert m["roe"]["passive_sources"] == ["ct.passive.lab"]
    for s in m["passive_sources"]:
        assert ipaddress.ip_address(s["ip"]) not in tnet
        assert not s["fqdn"].endswith("." + m["domain"])
    for e in m["endpoints"]:
        assert e["fqdn"] in names


def test_options_must_come_from_catalog(monkeypatch):
    cat = g.catalog()
    with pytest.raises(ValueError):
        g.check_option("juice-shop", cat["apps"]["juice-shop"], "signal_leak_ratio", {"choice": [0.1]})
    with pytest.raises(ValueError):
        g.check_option("juice-shop", cat["apps"]["juice-shop"], "port", {"choice": [3000, 1234]})
    with pytest.raises(ValueError):
        g.check_option("wordpress", cat["apps"]["wordpress"], "post_count", {"range": [1, 99]})


def test_catalog_options_have_docs():
    for app_id, app in g.catalog()["apps"].items():
        assert "@sha256:" in app["image"], app_id
        for name, o in (app.get("options") or {}).items():
            assert o.get("doc", "").startswith("https://"), (app_id, name)
            assert "leak" not in name and "ratio" not in name


def test_roe_file_matches_gateway(tmp_path):
    from reconf.gateway.gateway import Gateway
    from reconf.schema import Action
    out, m, _ = g.build("t03", 1, out=str(tmp_path / "t"), certs=False, et_open=False)
    roe = json.loads((tmp_path / "t" / "roe.json").read_text())
    gw = Gateway(roe["allow_domains"], roe["allow_cidrs"], budget={"requests": 10},
                 killfile=str(tmp_path / "KILL"), passive_sources=roe["passive_sources"])
    ct = m["passive_sources"][0]
    assert gw.authorize(Action(name="ct_lookup", adapter="x", target=ct["fqdn"])).allow
    assert not gw.authorize(Action(name="http_probe", adapter="httpx", target=ct["fqdn"])).allow
    assert not gw.authorize(Action(name="http_probe", adapter="httpx", target=ct["ip"])).allow
    assert gw.authorize(Action(name="http_probe", adapter="httpx", target=m["endpoints"][0]["fqdn"])).allow
