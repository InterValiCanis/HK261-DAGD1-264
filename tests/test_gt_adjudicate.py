"""Quy tac phan xu oracle (fixture): soft-404, redirect, WAF/rate limit, wildcard DNS, thu muc liet ke, header."""
import pytest

from v2.gt import adjudicate as A

SPA = {"status": 200, "body_sha256": "spa", "length": 900}
TOK = A.NX_TOKEN + "abc123"


def fp_of(resp, origin="http://h.example.lab:80"):
    return A.fingerprint([(f"{origin}/{TOK}", TOK, resp), (f"{origin}/{TOK}2.html", TOK + "2", resp)])


# ---- soft-404
def test_spa_soft404_absent_but_root_exists():
    fp = fp_of(SPA)
    u = "http://h.example.lab:80"
    assert A.classify(SPA, u + "/admin", "/admin", fp) == "absent_soft404"
    assert A.classify(SPA, u + "/", "/", fp) == "exists"                     # '/' luon la endpoint cua origin
    real = {"status": 200, "body_sha256": "other"}
    assert A.classify(real, u + "/api/Products", "/api/Products", fp) == "exists"


def test_redirect_everything_to_login_is_soft404():
    login = {"status": 302, "location": "/login"}
    fp = fp_of(login)
    u = "http://h.example.lab:80"
    assert A.classify({"status": 302, "location": "/login"}, u + "/foo", "/foo", fp) == "absent_soft404"
    assert A.classify({"status": 200, "body_sha256": "x"}, u + "/login", "/login", fp) == "exists"


def test_http_to_https_redirect_listener_is_soft404():
    origin = "http://h.example.lab:80"
    fp = A.fingerprint([(f"{origin}/{TOK}", TOK, {"status": 301, "location": f"https://h.example.lab/{TOK}"})])
    r = {"status": 301, "location": "https://h.example.lab/wp-login.php"}
    assert A.classify(r, origin + "/wp-login.php", "/wp-login.php", fp) == "absent_soft404"


def test_no_fingerprint_when_random_paths_404():
    assert A.fingerprint([("http://h:80/x", TOK, {"status": 404, "body_sha256": "nf"})]) == []


# ---- trang thai
@pytest.mark.parametrize("st,verdict", [(200, "exists"), (204, "exists"), (401, "exists"), (403, "exists"),
                                        (405, "exists"), (404, "absent"), (400, "other"), (500, "other"),
                                        (429, "rate_limited"), (None, "error")])
def test_status_classes(st, verdict):
    assert A.classify({"status": st, "body_sha256": "b"}, "http://h:80/p", "/p", []) == verdict


def test_redirect_same_origin_exists_other_origin_is_candidate_only():
    u = "http://s.example.lab:9000/"
    assert A.classify({"status": 302, "location": "/login"}, "http://h.example.lab:80/admin", "/admin", []) == "exists"
    assert A.classify({"status": 307, "location": "http://s.example.lab:9001"}, u, "/x", []) == "redirect_other"
    assert A.classify({"status": 301, "location": "https://h.example.lab/a"}, "http://h.example.lab:80/a", "/a",
                      []) == "redirect_other"
    assert A.same_origin("/x", "https://h.example.lab:443/y") and not A.same_origin("http://evil.test/", "http://h:80/")


def test_waf_block_detected_only_on_waf_origin():
    crs = {"status": 403, "body_head": "<html><head><title>403 Forbidden</title></head><body>"
                                       "<center><h1>403 Forbidden</h1></center><hr><center>nginx</center>"}
    assert A.classify(crs, "https://h:443/x.bak", "/x.bak", [], waf=True) == "waf_blocked"
    assert A.classify(crs, "https://h:443/x.bak", "/x.bak", [], waf=False) == "exists"
    app403 = {"status": 403, "body_head": "Error: Only .md and .pdf files are allowed!"}
    assert A.classify(app403, "https://h:443/ftp/a.bak", "/ftp/a.bak", [], waf=True) == "exists"


# ---- wildcard DNS
def test_wildcard_name_not_a_host_when_default_server():
    default = {"status": 200, "body_sha256": "welcome"}
    assert not A.wildcard_is_host("zz.example.lab", {"www.example.lab"}, set(), default,
                                  {"status": 200, "body_sha256": "welcome"})
    assert A.wildcard_is_host("zz.example.lab", set(), set(), default, {"status": 200, "body_sha256": "own-vhost"})
    assert A.wildcard_is_host("www.example.lab", {"www.example.lab"}, set(), default, default)
    assert not A.wildcard_is_host("zz.example.lab", set(), set(), default, {"status": None})


# ---- thu muc liet ke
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
    rx = r"[A-Za-z][\w.-]*/\d+(\.\d+)+"
    assert A.header_versions({"server": "nginx/1.27.5", "x-powered-by": "PHP/8.3.31"}, rx) == \
        {"server": "nginx/1.27.5", "x-powered-by": "PHP/8.3.31"}
    assert A.header_versions({"server": "nginx", "x-powered-by": "Express"}, rx) == {}
