"""Do phu route phia may chu: parser access log (proxy/app/Zeek), chuan hoa route, ham do phu."""
from v2 import coverage as C
from v2.gt.routes import normalize_route, pattern_regex

NGINX = ['{"time":"t","client":"10.10.250.5","host":"shop.example.lab","port":"80","scheme":"http",'
         '"method":"GET","uri":"/api/Products/12","status":200}',
         '{"time":"t","client":"10.10.250.5","host":"shop.example.lab","port":"80","scheme":"http",'
         '"method":"GET","uri":"/api/Products/7","status":200}', "garbage"]
TRAEFIK = ['{"RequestHost":"orders.example.lab","RequestMethod":"GET","RequestPath":"/rest/basket/3",'
           '"entryPointName":"websecure","DownstreamStatus":401}',
           '{"RequestHost":"orders.example.lab","RequestMethod":"GET","RequestPath":"/api/rawdata",'
           '"entryPointName":"traefik"}']
CADDY = ['{"level":"info","logger":"http.log.access","request":{"remote_ip":"10.10.250.5","host":"grafana.example.lab",'
         '"method":"GET","uri":"/api/health","tls":{"version":772}},"status":200}',
         '{"request":{"host":"s3.example.lab:8080","method":"HEAD","uri":"/"}}']
ZEEK = ["#separator \\x09", "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\ttrans_depth\tmethod\thost\turi",
        "1\tC1\t10.10.250.5\t5555\t10.10.0.90\t9090\t1\tGET\tprom.example.lab:9090\t/api/v1/targets",
        "1\tC2\t10.10.250.5\t5556\t10.10.0.11\t80\t1\tGET\twww.example.lab\t/",
        "1\tC3\t10.10.250.5\t5557\t10.10.0.90\t9090\t1\t-\t-\t-"]
APP = ['10.10.250.5 - - [09/Dec/2026:10:00:00 +0000] "GET /wp-login.php HTTP/1.1" 200 4521 "-" "UA"',
       'logger=context userId=0 orgId=0 uname= t=2026 level=info msg="Request Completed" method=GET path=/api/health status=200',
       '[2026-12-09 10:00:00] INFO "GET /ghost/api/admin/site/" 200 12ms',
       '[Wed Dec  9 10:00:00 2026] 10.10.250.5:40000 [200]: GET /?username=',
       'no request here']


def test_normalize_route():
    assert normalize_route("/api/Products/12") == "/api/Products/{id}"
    assert normalize_route("/rest/x/0b9f6e6c-1c55-4a8e-9a39-7c0d3e2b1f00/") == "/rest/x/{uuid}"
    assert normalize_route("/?p=42&utm=x") == "/?p={id}"
    assert normalize_route("/?rest_route=/wp/v2/users/3") == "/?rest_route=/wp/v2/users/{id}"
    assert normalize_route("/build/0123456789abcdef0123/x") == "/build/{hash}/x"
    assert normalize_route("/") == "/" and normalize_route("/wp-admin/") == "/wp-admin"


def test_pattern_regex():
    assert pattern_regex("/rest/products/{id}/reviews").match(normalize_route("/rest/products/5/reviews"))
    assert pattern_regex("/snippets/{challenge}").match("/snippets/scoreBoardChallenge")
    assert pattern_regex("/assets/**").match("/assets/public/images/a.png")
    assert pattern_regex("/*.js").match("/main.js") and not pattern_regex("/*.js").match("/a/main.js")
    assert pattern_regex("/?p={id}").match(normalize_route("/?p=9"))


def test_parsers():
    assert list(C.parse_nginx_json(NGINX))[0] == ("GET", "http", "shop.example.lab", 80, "/api/Products/12")
    eps = {"websecure": ("https", 443), "traefik": ("http", 8080)}
    assert list(C.parse_traefik_json(TRAEFIK, eps)) == [("GET", "https", "orders.example.lab", 443, "/rest/basket/3"),
                                                        ("GET", "http", "orders.example.lab", 8080, "/api/rawdata")]
    assert list(C.parse_caddy_json(CADDY)) == [("GET", "https", "grafana.example.lab", 443, "/api/health"),
                                               ("HEAD", "http", "s3.example.lab", 8080, "/")]
    z = list(C.parse_zeek_http(ZEEK, only_resp={"10.10.0.90"}))
    assert z == [("GET", "http", "prom.example.lab", 9090, "/api/v1/targets")]
    assert list(C.parse_app_log(APP)) == [("GET", "/wp-login.php"), ("GET", "/api/health"),
                                          ("GET", "/ghost/api/admin/site/"), ("GET", "/?username=")]


def test_touched_set_unique_and_ip_origin():
    origins = ["http://shop.example.lab:80", "http://10.10.0.234:8080"]
    recs = list(C.parse_nginx_json(NGINX)) + [("GET", "http", "orders.example.lab", 8080, "/api/rawdata"),
                                              ("GET", "http", "evil.test", 81, "/")]
    t = C.touched_set(recs, origins)
    assert t == {("GET", "http://shop.example.lab:80", "/api/Products/{id}"),
                 ("GET", "http://10.10.0.234:8080", "/api/rawdata")}


def test_coverage_ratio():
    pats = {"http://shop.example.lab:80": ["/", "/api/Products/{id}", "/assets/**", "/ftp"],
            "http://p.example.lab:9090": ["/metrics"]}
    touched = {("GET", "http://shop.example.lab:80", "/api/Products/{id}"),
               ("GET", "http://shop.example.lab:80", "/assets/i18n/en.json"),
               ("POST", "http://shop.example.lab:80", "/ftp"),            # POST khong tinh
               ("GET", "http://other:80", "/metrics")}
    cov = C.coverage(touched, pats)
    assert (cov["covered"], cov["total"], cov["ratio"]) == (2, 5, 0.4)
    assert cov["per_origin"]["http://p.example.lab:9090"] == {"covered": 0, "total": 1}
    assert C.coverage(set(), {})["ratio"] == 0.0
