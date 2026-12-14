"""TASK 32a/b/c/d/e (bổ sung sau pilot, SV duyệt 14/12 08:49): profile, seed thêm, lặp, đo — offline."""
import ast
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen"), os.path.join(ROOT, "scripts")]

from reconf.lib import library as L, policies as P  # noqa: E402

SPEC = {   # notes/baselines_spec.md (range-v2 3e1cbe1), bảng TASK 32a
    "fixed_low": ["ct_log_query", "passive_dns", "dns_brute_small", "ports_web", "http_probe", "tech_fingerprint",
                  "robots_sitemap", "crawl_shallow", "cd_api", "nuclei_tech"],
    "fixed_default": ["ct_log_query", "passive_dns", "dns_brute_small", "ports_web", "ports_web_alt", "ports_admin",
                      "http_probe", "tech_fingerprint", "robots_sitemap", "crawl_deep", "cd_generic", "nuclei_tech",
                      "nuclei_exposure_info"],
}
AGG_DROP = {"dns_brute_small", "ports_web", "ports_web_alt", "ports_admin", "crawl_shallow", "crawl_deep"}


def test_library_hash_frozen():
    assert L.library_config_sha256().startswith("6f995179")


def test_profile_orders_match_spec():
    for k, v in SPEC.items():
        assert P.PROFILE_ORDERS[k] == v
    agg = P.PROFILE_ORDERS["fixed_aggressive"]
    assert agg == [a for a in L.ORDER if a not in AGG_DROP]
    for a in ("dns_brute_large", "ip_sweep", "ports_top1000", "crawl_deep_large", "dirlist_expand", "tls_san",
              "vhost_enum", "js_link_extract", "openapi_probe", "extracted_verify", "nuclei_tech",
              "nuclei_exposure_info", "cd_generic", "cd_api", "cd_admin", "cd_backup_config", "cd_tech_specific"):
        assert a in agg


def test_orders_follow_library_order():
    for v in P.PROFILE_ORDERS.values():
        assert v == sorted(v, key=L.ORDER.index)


def test_profiles_are_prefix_and_rates():
    for k in P.PROFILE_ORDERS:
        assert P.ALL_REGISTRY[k] == ("fixed", "prefix") and k not in P.REGISTRY and k not in P.PREFIX_POLICIES
    assert P.PROFILE_RATE == {"fixed_low": 5}
    assert all(r <= L.RATE_LIMIT for r in P.PROFILE_RATE.values())


def test_locked_baselines_unchanged():
    locked = {"passive_only", "fixed_all", "best_fixed_dev", "workflow_reproduced", "best_fixed_dev_fill",
              "oracle_fixed", "random_fill", "greedy_static", "eps_greedy", "ucb", "linucb_cost_only", "dp_privileged"}
    assert set(P.REGISTRY) == locked and set(P.ALL_REGISTRY) == locked | set(P.PROFILE_ORDERS)


def test_seed_k():
    import p7_run as R
    import hashlib
    assert R.policy_seed("t01-s1", 1000) == int(hashlib.sha256(b"t01-s1|1000").hexdigest()[:8], 16)   # = pilot
    ks = {R.policy_seed("t01-s1", 1000, k) for k in range(10)}
    assert len(ks) == 10
    assert R.policy_seed("t01-s1", 1000, 3) == int(hashlib.sha256(b"t01-s1|1000|3").hexdigest()[:8], 16)


def test_make_policy_profiles():
    import p7_run as R
    for k in P.PROFILE_ORDERS:
        sp = R.make_policy(k, "t01-s1", 10000, {})
        assert sp["kind"] == "fixed" and sp["order"] == P.PROFILE_ORDERS[k] and sp["policy"] == "fixed"


def test_job_dir_suffix():
    import p7_run as R
    assert R.job_dir("t01-s1", "random_fill", 1000, "_k3").endswith(os.path.join("t01-s1", "random_fill_B1000_k3"))
    assert R.job_dir("t01-s1", "fixed_all", 10000, "_r1").endswith(os.path.join("t01-s1", "fixed_all_r1"))
    assert R.job_dir("t01-s1", "fixed_all", 10000).endswith(os.path.join("t01-s1", "fixed_all"))


def test_policies_do_not_import_scorer_or_gt():
    src = open(os.path.join(ROOT, "src", "reconf", "lib", "policies.py"), encoding="utf-8").read()
    mods = set()
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Import):
            mods |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            mods.add(n.module or "")
            mods |= {a.name for a in n.names}
    assert not any("score" in m or "gt" in m.lower().split(".")[-1] for m in mods), mods
