# Kiem tra cong thuc tran doc lap - t02-s1

ok = True

- [x] domain_dns: doc lap 5/6 == lib 5/6
- [x] domain_dns: tong = tim thay + truot (6 = 5 + 1)
- [x] domain_dns: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] domain_dns: moi muc nhan trong diag deu la muc truot that
- [x] ip: doc lap 2/3 == lib 2/3
- [x] ip: tong = tim thay + truot (3 = 2 + 1)
- [x] ip: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] ip: moi muc nhan trong diag deu la muc truot that
- [x] service: doc lap 4/5 == lib 4/5
- [x] service: tong = tim thay + truot (5 = 4 + 1)
- [x] service: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] service: moi muc nhan trong diag deu la muc truot that
- [x] technology: doc lap 4/6 == lib 4/6
- [x] technology: tong = tim thay + truot (6 = 4 + 2)
- [x] technology: truot = tong nhan (2 = 2), khong muc thieu nhan
- [x] technology: moi muc nhan trong diag deu la muc truot that
- [x] endpoint: doc lap 31/82 == lib 31/82
- [x] endpoint: tong = tim thay + truot (82 = 31 + 51)
- [x] endpoint: truot = tong nhan (51 = 51), khong muc thieu nhan
- [x] endpoint: moi muc nhan trong diag deu la muc truot that
- [x] exposure: doc lap 7/19 == lib 7/19
- [x] exposure: tong = tim thay + truot (19 = 7 + 12)
- [x] exposure: truot = tong nhan (12 = 12), khong muc thieu nhan
- [x] exposure: moi muc nhan trong diag deu la muc truot that
- [x] macro doc lap (K_eff=6) 0.6189 ~ lib 0.6189 (|d| <= 1e-4)
- [x] domain_dns: FP doc lap 2 == harness tinh lai 2; precision 0.7143 == 0.7143
- [x] ip: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] service: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] technology: FP doc lap 3 == harness tinh lai 3; precision 0.5714 == 0.5714
- [x] endpoint: FP doc lap 1731 == harness tinh lai 1731; precision 0.0193 == 0.0193
- [x] exposure: FP doc lap 591 == harness tinh lai 591; precision 0.015 == 0.015
- [x] K_eff 6 == harness tinh lai 6; micro 0.438 == 0.438
- [x] U_alpha doc lap {'1': -8.2225, '2': -17.0639} == harness tinh lai {'1': -8.2225, '2': -17.0639}
- [x] FP loai GT rong {} == harness tinh lai {}
- [x] trung tinh (waf_protected) doc lap [0, 0, 0, 0, 0, 0] == harness tinh lai [0, 0, 0, 0, 0, 0]
- [x] [relaxed] doc lap TP/FP/trung tinh == harness (130 fact relaxed_exists)
- [x] [relaxed] macro 0.6201 / micro 0.4426 / U {'1': -8.4379, '2': -17.496} == harness 0.6201 / 0.4426 / {'1': -8.4379, '2': -17.496}
- [x] [strict] relaxed_exists trung tinh: so lieu khong doi khi them fact relaxed
- [x] (i) doc lap 0.6189 ~ diag 0.6189 (|d| <= 1e-4)
- [x] (ii) doc lap 0.6189 ~ diag 0.6189 (|d| <= 1e-4)

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 6 | 5 | 2 | 0.7143 | 0.8333 |
| ip | 3 | 2 | 0 | 1.0 | 0.6667 |
| service | 5 | 4 | 0 | 1.0 | 0.8 |
| technology | 6 | 4 | 3 | 0.5714 | 0.6667 |
| endpoint | 82 | 31 | 1731 | 0.0193 | 0.378 |
| exposure | 19 | 7 | 591 | 0.015 | 0.3684 |

macro (K_eff=6) = 0.6189; micro = 0.438; U_alpha = {'1': -8.2225, '2': -17.0639}; FP tren loai GT rong = {}

## domain_dns

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `example.lab` | `example.lab` | ct_log_query |
| `journal.example.lab` | `journal.example.lab` | ct_log_query |
| `www.example.lab` | `www.example.lab` | ct_log_query |
| `ns.example.lab` | `ns.example.lab` | dns_brute_small |
| `digest.example.lab` | `digest.example.lab` | passive_dns |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `db-admin.example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |

## ip

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.53` | `10.10.0.53` | dns_brute_small |
| `10.10.0.220` | `10.10.0.220` | dns_brute_small |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `10.10.0.68` | M3 | {"cause_lib": "khong_ten_nao_phan_giai_toi_IP"} |

## service

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.220:8080/http` | `10.10.0.220:8080/http` | http_probe |
| `10.10.0.53:53/dns` | `10.10.0.53:53/dns` | dns_brute_small |
| `10.10.0.220:80/http` | `10.10.0.220:80/http` | http_probe |
| `10.10.0.220:443/https` | `10.10.0.220:443/https` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `10.10.0.68:8081/http` | M3 | {"cause_lib": "cong_khong_nam_trong_tap_quet"} |

## technology

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `wordpress` | `wordpress` | http_probe |
| `nginx` | `nginx` | http_probe |
| `modsecurity-crs` | `modsecurity-crs` | crawl_deep |
| `ghost` | `ghost` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `phpmyadmin` | M3 | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": [{"rule": "M3_tech", "services": ["10.10.0.68:8081/http"], "origins_on_services" |
| `apache` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |

## endpoint

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `https://journal.example.lab/robots.txt` | `https://journal.example.lab/robots.txt` | robots_sitemap |
| `https://journal.example.lab/wp-content` | `https://journal.example.lab/wp-content` | cd_tech_specific |
| `https://journal.example.lab/wp-mail.php` | `https://journal.example.lab/wp-mail.php` | cd_tech_specific |
| `https://journal.example.lab/comments/feed` | `https://journal.example.lab/comments/feed` | crawl_shallow |
| `https://journal.example.lab/license.txt` | `https://journal.example.lab/license.txt` | cd_backup_config |
| `https://journal.example.lab/wp-includes` | `https://journal.example.lab/wp-includes` | cd_tech_specific |
| `https://journal.example.lab/` | `https://journal.example.lab/` | http_probe |
| `https://journal.example.lab/wp-content/themes` | `https://journal.example.lab/wp-content/themes` | cd_tech_specific |
| `https://journal.example.lab/xmlrpc.php` | `https://journal.example.lab/xmlrpc.php` | cd_generic |
| `https://example.lab/index.html` | `https://example.lab/index.html` | cd_generic |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `http://db-admin.example.lab:8081/templates` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/templates", "app": "phpmyadmin", "u1_check": {"oracle_labe |
| `http://digest.example.lab:8080/` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/", "app": "ghost", "u1_check": {"oracle_label": "exists", "s |
| `http://db-admin.example.lab:8081/README` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/README", "app": "phpmyadmin", "u1_check": {"oracle_label": |
| `http://db-admin.example.lab:8081/config.sample.inc.php` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/config.sample.inc.php", "app": "phpmyadmin", "u1_check": { |
| `http://db-admin.example.lab:8081/show_config_errors.php` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/show_config_errors.php", "app": "phpmyadmin", "u1_check":  |
| `http://db-admin.example.lab:8081/` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/", "app": "phpmyadmin", "u1_check": {"oracle_label": "exis |
| `http://digest.example.lab:8080/sitemap-posts.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/sitemap-posts.xml", "app": "ghost", "u1_check": {"oracle_lab |
| `https://journal.example.lab/wp-json/wp/v2/media` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/media", "app": "wordpress" |
| `http://db-admin.example.lab:8081/libraries` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/libraries", "app": "phpmyadmin", "u1_check": {"oracle_labe |
| `http://digest.example.lab:8080/rss` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/rss", "app": "ghost", "u1_check": {"oracle_label": "exists", |

## exposure

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `version_disclosure:https://journal.example.lab:443#header:x-powered-by` | `version_disclosure:https://journal.example.lab:443#header:x-powered-by` | http_probe |
| `version_disclosure:https://example.lab:443#header:server` | `version_disclosure:https://example.lab:443#header:server` | http_probe |
| `version_disclosure:http://10.10.0.220:80#header:server` | `version_disclosure:http://10.10.0.220:80#header:server` | http_probe |
| `version_disclosure:https://journal.example.lab:443#header:server` | `version_disclosure:https://journal.example.lab:443#header:server` | http_probe |
| `version_disclosure:https://journal.example.lab/readme.html` | `version_disclosure:https://journal.example.lab/readme.html` | cd_backup_config |
| `version_disclosure:https://www.example.lab:443#header:server` | `version_disclosure:https://www.example.lab:443#header:server` | http_probe |
| `admin_login:https://journal.example.lab/wp-login.php` | `admin_login:https://journal.example.lab/wp-login.php` | crawl_deep |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `admin_login:http://db-admin.example.lab:8081/index.php` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://db-admin.example.lab:8081/index.php"} |
| `version_disclosure:http://db-admin.example.lab:8081#header:server` | M3 | {"cause_lib": "header_chua_quan_sat", "was_unclassified": true, "rule_trail": [{"rule": "M3_header", "origin": "http://db-admin.example.lab:8081", "why": "khong |
| `admin_login:http://digest.example.lab:8080/ghost` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://digest.example.lab:8080/ghost"} |
| `version_disclosure:http://db-admin.example.lab:8081/README` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://db-admin.example.lab:8081/README"} |
| `admin_login:http://db-admin.example.lab:8081/` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://db-admin.example.lab:8081/"} |
| `version_disclosure:http://db-admin.example.lab:8081/ChangeLog` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://db-admin.example.lab:8081/ChangeLog"} |
| `api_docs:https://journal.example.lab/wp-json` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| `version_disclosure:http://digest.example.lab:8080#header:server` | M3 | {"cause_lib": "header_chua_quan_sat", "was_unclassified": true, "rule_trail": [{"rule": "M3_header", "origin": "http://digest.example.lab:8080", "why": "khong a |
| `version_disclosure:http://digest.example.lab:8080/ghost/api/admin/site` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://digest.example.lab:8080/ghost/api/admin/site"} |
| `version_disclosure:http://db-admin.example.lab:8081#header:x-powered-by` | M3 | {"cause_lib": "header_chua_quan_sat", "was_unclassified": true, "rule_trail": [{"rule": "M3_header", "origin": "http://db-admin.example.lab:8081", "why": "khong |
