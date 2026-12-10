# Kiem tra cong thuc tran doc lap - t02-s2

ok = True

- [x] domain_dns: doc lap 6/6 == lib 6/6
- [x] domain_dns: tong = tim thay + truot (6 = 6 + 0)
- [x] domain_dns: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] domain_dns: moi muc nhan trong diag deu la muc truot that
- [x] ip: doc lap 3/3 == lib 3/3
- [x] ip: tong = tim thay + truot (3 = 3 + 0)
- [x] ip: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] ip: moi muc nhan trong diag deu la muc truot that
- [x] service: doc lap 5/5 == lib 5/5
- [x] service: tong = tim thay + truot (5 = 5 + 0)
- [x] service: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] service: moi muc nhan trong diag deu la muc truot that
- [x] technology: doc lap 6/7 == lib 6/7
- [x] technology: tong = tim thay + truot (7 = 6 + 1)
- [x] technology: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] technology: moi muc nhan trong diag deu la muc truot that
- [x] endpoint: doc lap 32/63 == lib 32/63
- [x] endpoint: tong = tim thay + truot (63 = 32 + 31)
- [x] endpoint: truot = tong nhan (31 = 31), khong muc thieu nhan
- [x] endpoint: moi muc nhan trong diag deu la muc truot that
- [x] exposure: doc lap 9/13 == lib 9/13
- [x] exposure: tong = tim thay + truot (13 = 9 + 4)
- [x] exposure: truot = tong nhan (4 = 4), khong muc thieu nhan
- [x] exposure: moi muc nhan trong diag deu la muc truot that
- [x] macro doc lap (K_eff=6) 0.8429 ~ lib 0.8429 (|d| <= 1e-4)
- [x] domain_dns: FP doc lap 2 == harness tinh lai 2; precision 0.75 == 0.75
- [x] ip: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] service: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] technology: FP doc lap 2 == harness tinh lai 2; precision 0.75 == 0.75
- [x] endpoint: FP doc lap 18326 == harness tinh lai 18326; precision 0.002 == 0.002
- [x] exposure: FP doc lap 18439 == harness tinh lai 18439; precision 0.0006 == 0.0006
- [x] K_eff 6 == harness tinh lai 6; micro 0.6289 == 0.6289
- [x] U_alpha doc lap {'1': -284.1392, '2': -569.1213} == harness tinh lai {'1': -284.1392, '2': -569.1213}
- [x] FP loai GT rong {} == harness tinh lai {}
- [x] trung tinh (waf_protected) doc lap [0, 0, 0, 0, 0, 0] == harness tinh lai [0, 0, 0, 0, 0, 0]
- [x] [relaxed] doc lap TP/FP/trung tinh == harness (65 fact relaxed_exists)
- [x] [relaxed] macro 0.8442 / micro 0.6327 / U {'1': -283.5471, '2': -567.9383} == harness 0.8442 / 0.6327 / {'1': -283.5471, '2': -567.9383}
- [x] [strict] relaxed_exists trung tinh: so lieu khong doi khi them fact relaxed
- [x] (i) doc lap 0.8429 ~ diag 0.8429 (|d| <= 1e-4)
- [x] (ii) doc lap 0.8429 ~ diag 0.8429 (|d| <= 1e-4)

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 6 | 6 | 2 | 0.75 | 1.0 |
| ip | 3 | 3 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 1.0 | 1.0 |
| technology | 7 | 6 | 2 | 0.75 | 0.8571 |
| endpoint | 63 | 32 | 18326 | 0.002 | 0.5079 |
| exposure | 13 | 9 | 18439 | 0.0006 | 0.6923 |

macro (K_eff=6) = 0.8429; micro = 0.6289; U_alpha = {'1': -284.1392, '2': -569.1213}; FP tren loai GT rong = {}

## domain_dns

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `database.example.lab` | `database.example.lab` | passive_dns |
| `blog.example.lab` | `blog.example.lab` | dns_brute_small |
| `example.lab` | `example.lab` | ct_log_query |
| `ns.example.lab` | `ns.example.lab` | dns_brute_small |
| `site.example.lab` | `site.example.lab` | ct_log_query |
| `digest.example.lab` | `digest.example.lab` | ct_log_query |

| truot (GT) | nhan | bang chung |
|---|---|---|

## ip

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.53` | `10.10.0.53` | dns_brute_small |
| `10.10.0.196` | `10.10.0.196` | dns_brute_small |
| `10.10.0.52` | `10.10.0.52` | dns_brute_small |

| truot (GT) | nhan | bang chung |
|---|---|---|

## service

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.196:8080/http` | `10.10.0.196:8080/http` | http_probe |
| `10.10.0.53:53/dns` | `10.10.0.53:53/dns` | dns_brute_small |
| `10.10.0.52:80/http` | `10.10.0.52:80/http` | http_probe |
| `10.10.0.52:443/https` | `10.10.0.52:443/https` | http_probe |
| `10.10.0.52:8443/https` | `10.10.0.52:8443/https` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|

## technology

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `adminer` | `adminer` | http_probe |
| `php` | `php` | http_probe |
| `wordpress` | `wordpress` | http_probe |
| `nginx` | `nginx` | http_probe |
| `modsecurity-crs` | `modsecurity-crs` | crawl_deep |
| `ghost` | `ghost` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `apache` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |

## endpoint

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `http://blog.example.lab/wp-login.php` | `http://blog.example.lab/wp-login.php` | crawl_deep |
| `http://blog.example.lab/wp-json/wp/v2/posts` | `http://blog.example.lab/wp-json/wp/v2/posts` | cd_tech_specific |
| `http://database.example.lab:8080/` | `http://database.example.lab:8080/` | http_probe |
| `http://blog.example.lab/wp-admin` | `http://blog.example.lab/wp-admin` | crawl_shallow |
| `http://blog.example.lab/wp-json` | `http://blog.example.lab/wp-json` | crawl_shallow |
| `http://blog.example.lab/wp-admin/admin-post.php` | `http://blog.example.lab/wp-admin/admin-post.php` | cd_tech_specific |
| `http://blog.example.lab/wp-activate.php` | `http://blog.example.lab/wp-activate.php` | cd_tech_specific |
| `http://blog.example.lab/wp-includes` | `http://blog.example.lab/wp-includes` | cd_generic |
| `https://example.lab/index.html` | `https://example.lab/index.html` | cd_generic |
| `http://blog.example.lab/wp-cron.php` | `http://blog.example.lab/wp-cron.php` | cd_tech_specific |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `https://digest.example.lab:8443/sitemap-pages.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/sitemap-pages.xml", "app": "ghost", "u1_check": {"oracle_la |
| `http://blog.example.lab/wp-json/wp/v2/types` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/types", "app": "wordpress", "u1 |
| `https://digest.example.lab:8443/ghost/api/content/settings` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/ghost/api/content/settings", "app": "ghost", "u1_check": {" |
| `http://blog.example.lab/wp-json/wp/v2/taxonomies` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/taxonomies", "app": "wordpress" |
| `http://blog.example.lab/wp-json/wp/v2/comments` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/comments", "app": "wordpress",  |
| `https://digest.example.lab:8443/ghost/api/content/posts` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/ghost/api/content/posts", "app": "ghost", "u1_check": {"ora |
| `https://digest.example.lab:8443/sitemap-tags.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/sitemap-tags.xml", "app": "ghost", "u1_check": {"oracle_lab |
| `https://digest.example.lab:8443/robots.txt` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/robots.txt", "app": "ghost", "u1_check": {"oracle_label": " |
| `http://blog.example.lab/wp-json/wp/v2/categories` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/categories", "app": "wordpress" |
| `https://digest.example.lab:8443/members/api/site` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/members/api/site", "app": "ghost", "u1_check": {"oracle_lab |

## exposure

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `version_disclosure:http://database.example.lab:8080#header:x-powered-by` | `version_disclosure:http://database.example.lab:8080#header:x-powered-by` | http_probe |
| `version_disclosure:https://example.lab:443#header:server` | `version_disclosure:https://example.lab:443#header:server` | http_probe |
| `version_disclosure:https://site.example.lab:443#header:server` | `version_disclosure:https://site.example.lab:443#header:server` | http_probe |
| `version_disclosure:http://10.10.0.52:80#header:server` | `version_disclosure:http://10.10.0.52:80#header:server` | http_probe |
| `version_disclosure:http://blog.example.lab/readme.html` | `version_disclosure:http://blog.example.lab/readme.html` | cd_backup_config |
| `version_disclosure:http://blog.example.lab:80#header:x-powered-by` | `version_disclosure:http://blog.example.lab:80#header:x-powered-by` | http_probe |
| `admin_login:http://database.example.lab:8080/` | `admin_login:http://database.example.lab:8080/` | http_probe |
| `version_disclosure:http://blog.example.lab:80#header:server` | `version_disclosure:http://blog.example.lab:80#header:server` | http_probe |
| `admin_login:http://blog.example.lab/wp-login.php` | `admin_login:http://blog.example.lab/wp-login.php` | crawl_deep |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `version_disclosure:https://digest.example.lab:8443/ghost/api/admin/site` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://digest.example.lab:8443/ghost/api/admin/site"} |
| `version_disclosure:https://digest.example.lab:8443#header:server` | M3 | {"cause_lib": "header_chua_quan_sat", "was_unclassified": true, "rule_trail": [{"rule": "M3_header", "origin": "https://digest.example.lab:8443", "why": "khong  |
| `api_docs:http://blog.example.lab/wp-json` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| `admin_login:https://digest.example.lab:8443/ghost` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://digest.example.lab:8443/ghost"} |
