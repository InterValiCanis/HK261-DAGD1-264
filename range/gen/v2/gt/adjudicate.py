"""Quy tac phan xu cua oracle. Phan loai phan hoi = reconf.classify (Q1: DUNG CHUNG voi bo cham, cung mot ham).

Them o day (chi phia oracle, dac quyen): wildcard DNS.
Xu ly nhan 'blocked' (CRS / 429): oracle hoi lai backend truc tiep; muc chi xac minh duoc qua backend -> tang
waf_protected trong gt.json (KHONG vao mau so recall, Q2).
"""
from reconf.classify import (  # noqa: F401  (tai xuat: oracle + test dung qua module nay)
    LABELS, Label, classify, fingerprint, matches_fp, same_origin, origin_of, is_crs_block, is_relaxed,
    is_listing, listing_entries, header_versions, NX_TOKEN, RELAXED_STATUS, BEHAVIOR_MIN, behavior_sig, nx_suffixes,
    PREFIX_K, PREFIX_MAX, PREFIX_PROBES, dir_prefixes, prefix_candidates, prefix_probe_paths, prefix_fingerprint,
    matches_prefix, SIBLING_K, SIBLING_MAX, SIBLING_PROBES, string_stems, sibling_candidates, sibling_probe_paths,
    sibling_fingerprint, matches_sibling, SLASH_PROBES, slash_paths, slash_fingerprint, needs_slash)


def wildcard_is_host(name, explicit_records, vhosts, resp_default, resp_name):
    """Ten chi tro qua wildcard KHONG phai host rieng tru khi co vhost rieng (phan hoi khac server mac dinh)."""
    if name in explicit_records or name in vhosts:
        return True
    if resp_name.get("status") is None:
        return False
    same = (resp_name.get("status") == resp_default.get("status")
            and resp_name.get("body_sha256") == resp_default.get("body_sha256"))
    return not same
