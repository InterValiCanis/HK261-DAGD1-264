"""Quy tac phan xu (fixture): soft-404, redirect, blocked (CRS / 429), wildcard DNS, thu muc liet ke, header.
Nhan = reconf.classify (dung chung oracle + bo cham)."""
import pytest

from v2.gt import adjudicate as A

SPA = {"status": 200, "body_sha256": "spa", "length": 900}
TOK = A.NX_TOKEN + "abc123"
CRS_BODY = ("<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>"
            "\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
CRS_HDR = {"server": "nginx", "access-control-allow-origin": "*", "access-control-max-age": "3600",
           "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS"}


def fp_of(resp, origin="http://h.example.lab:80"):
    return A.fingerprint([(f"{origin}/{TOK}", TOK, resp), (f"{origin}/{TOK}2.html", TOK + "2", resp)])


def lab(resp, url, fp=None):
    return A.classify(resp, url, fp).label


def test_spa_soft404_but_root_exists():
    fp = fp_of(SPA)
    u = "http://h.example.lab:80"
    assert lab(SPA, u + "/admin", fp) == "soft404"
    assert lab(SPA, u + "/", fp) == "exists"
    assert lab({"status": 200, "body_sha256": "other"}, u + "/api/Products", fp) == "exists"


def test_redirect_everything_to_login_is_soft404():
    fp = fp_of({"status": 302, "location": "/login"})
    u = "http://h.example.lab:80"
    assert lab({"status": 302, "location": "/login"}, u + "/foo", fp) == "soft404"
    assert lab({"status": 200, "body_sha256": "x"}, u + "/login", fp) == "exists"


def test_http_to_https_redirect_listener_is_soft404():
    origin = "http://h.example.lab:80"
    fp = A.fingerprint([(f"{origin}/{TOK}", TOK, {"status": 301, "location": f"https://h.example.lab/{TOK}"})])
    r = {"status": 301, "location": "https://h.example.lab/wp-login.php"}
    assert lab(r, origin + "/wp-login.php", fp) == "soft404"


def test_no_fingerprint_when_random_paths_404():
    assert A.fingerprint([("http://h:80/x", TOK, {"status": 404, "body_sha256": "nf"})]) == []


@pytest.mark.parametrize("st,label,detail", [(200, "exists", "200"), (204, "exists", "204"), (401, "exists", "401"),
                                             (403, "exists", "403"), (405, "exists", "405"), (404, "absent", "404"),
                                             (400, "relaxed_exists", "http_400"), (422, "relaxed_exists", "http_422"),
                                             (500, "relaxed_exists", "http_500"), (501, "relaxed_exists", "http_501"),
                                             (429, "blocked", "rate_limited"), (None, "error", "no_response")])
def test_status_classes(st, label, detail):
    assert tuple(A.classify({"status": st, "body_sha256": "b"}, "http://h:80/p", [])) == (label, detail)


def test_relaxed_only_400_422_500_501():
    assert A.is_relaxed(A.classify({"status": 500}, "http://h:80/p"))
    assert A.is_relaxed(A.classify({"status": 422}, "http://h:80/p"))
    assert not A.is_relaxed(A.classify({"status": 502}, "http://h:80/p"))
    assert not A.is_relaxed(A.classify({"status": None}, "http://h:80/p"))
    fp = fp_of({"status": 500, "body_sha256": "err"})        # 500 giong van tay soft-404 -> KHONG relaxed
    assert A.classify({"status": 500, "body_sha256": "err"}, "http://h.example.lab:80/x", fp).label == "soft404"


def test_redirect_same_origin_exists_other_origin_is_candidate_only():
    assert lab({"status": 302, "location": "/login"}, "http://h.example.lab:80/admin") == "exists"
    assert lab({"status": 307, "location": "http://s.example.lab:9001"}, "http://s.example.lab:9000/x") == "redirect"
    assert lab({"status": 301, "location": "https://h.example.lab/a"}, "http://h.example.lab:80/a") == "redirect"
    assert A.same_origin("/x", "https://h.example.lab:443/y") and not A.same_origin("http://evil.test/", "http://h:80/")


def test_crs_block_page_is_blocked_by_fingerprint():
    crs = {"status": 403, "headers": CRS_HDR, "body_head": CRS_BODY}
    assert tuple(A.classify(crs, "https://h:443/x.bak")) == ("blocked", "waf_crs")
    # 403 mac dinh cua nginx KHONG co header CORS cua CRS -> exists (vd. thu muc khong co index)
    plain = {"status": 403, "headers": {"server": "nginx"}, "body_head": CRS_BODY}
    assert A.classify(plain, "https://h:443/x/").label == "exists"
    # 403 cua CHINH ung dung di qua CRS (CRS gan header CORS cho moi 403, than khac) -> exists
    app403 = {"status": 403, "headers": CRS_HDR, "body_head": "Error: Only .md and .pdf files are allowed!"}
    assert A.classify(app403, "https://h:443/ftp/a.bak").label == "exists"


def test_wildcard_name_not_a_host_when_default_server():
    default = {"status": 200, "body_sha256": "welcome"}
    assert not A.wildcard_is_host("zz.example.lab", {"www.example.lab"}, set(), default,
                                  {"status": 200, "body_sha256": "welcome"})
    assert A.wildcard_is_host("zz.example.lab", set(), set(), default, {"status": 200, "body_sha256": "own-vhost"})
    assert A.wildcard_is_host("www.example.lab", {"www.example.lab"}, set(), default, default)
    assert not A.wildcard_is_host("zz.example.lab", set(), set(), default, {"status": None})


def test_listing_serve_index_relative_to_request():
    body = "".join(f'<a href="{h}">' for h in [".", "ftp", "ftp/quarantine", "ftp/legal.md", "ftp/a.md.bak"])
    resp = {"status": 200, "body_head": "<title>listing directory /ftp</title>" + body}
    assert A.is_listing(resp)
    assert A.listing_entries(resp["body_head"], "/ftp") == ["/ftp/quarantine", "/ftp/legal.md", "/ftp/a.md.bak"]


def test_listing_apache_autoindex():
    body = ('<title>Index of /wp-includes</title><a href="?C=N;O=D">Name</a><a href="/">Parent Directory</a>'
            '<a href="js/">js/</a><a href="class-wp.php">class-wp.php</a><a href="../">up</a>'
            '<a href="http://evil.test/x">x</a>')
    assert A.is_listing({"status": 200, "body_head": body})
    assert A.listing_entries(body, "/wp-includes/") == ["/wp-includes/js/", "/wp-includes/class-wp.php"]
    assert not A.is_listing({"status": 403, "body_head": body})


def test_header_version_rule():
    assert A.header_versions({"server": "nginx/1.27.5", "x-powered-by": "PHP/8.3.31"}) == \
        {"server": "nginx/1.27.5", "x-powered-by": "PHP/8.3.31"}
    assert A.header_versions({"server": "nginx", "x-powered-by": "Express"}) == {}
