"""Chon test theo tang (pytest.ini). Duoi pytest-xdist (-n), test @serial bi bo chon va phai chay rieng: -m serial."""


def pytest_collection_modifyitems(config, items):
    n = getattr(config.option, "numprocesses", None)
    if not n:
        return
    if "serial" in (config.option.markexpr or "") and "not serial" not in (config.option.markexpr or ""):
        return
    keep, drop = [], []
    for it in items:
        (drop if it.get_closest_marker("serial") else keep).append(it)
    if drop:
        config.hook.pytest_deselected(items=drop)
        items[:] = keep
