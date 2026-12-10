# Kiem tra cong thuc tran doc lap - t04-s1

ok = True

- [x] domain_dns: doc lap 6/7 == lib 6/7
- [x] domain_dns: tong = tim thay + truot (7 = 6 + 1)
- [x] domain_dns: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] domain_dns: moi muc nhan trong diag deu la muc truot that
- [x] ip: doc lap 2/2 == lib 2/2
- [x] ip: tong = tim thay + truot (2 = 2 + 0)
- [x] ip: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] ip: moi muc nhan trong diag deu la muc truot that
- [x] service: doc lap 5/5 == lib 5/5
- [x] service: tong = tim thay + truot (5 = 5 + 0)
- [x] service: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] service: moi muc nhan trong diag deu la muc truot that
- [x] technology: doc lap 7/8 == lib 7/8
- [x] technology: tong = tim thay + truot (8 = 7 + 1)
- [x] technology: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] technology: moi muc nhan trong diag deu la muc truot that
- [x] endpoint: doc lap 108/172 == lib 108/172
- [x] endpoint: tong = tim thay + truot (172 = 108 + 64)
- [x] endpoint: truot = tong nhan (64 = 64), khong muc thieu nhan
- [x] endpoint: moi muc nhan trong diag deu la muc truot that
- [x] exposure: doc lap 20/30 == lib 20/30
- [x] exposure: tong = tim thay + truot (30 = 20 + 10)
- [x] exposure: truot = tong nhan (10 = 10), khong muc thieu nhan
- [x] exposure: moi muc nhan trong diag deu la muc truot that
- [x] macro doc lap (K_eff=6) 0.8378 ~ lib 0.8378 (|d| <= 1e-4)
- [x] domain_dns: FP doc lap 2 == harness tinh lai 2; precision 0.75 == 0.75
- [x] ip: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] service: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] technology: FP doc lap 3 == harness tinh lai 3; precision 0.7 == 0.7
- [x] endpoint: FP doc lap 20472 == harness tinh lai 20472; precision 0.0055 == 0.0055
- [x] exposure: FP doc lap 10877 == harness tinh lai 10877; precision 0.0018 == 0.0018
- [x] K_eff 6 == harness tinh lai 6; micro 0.6607 == 0.6607
- [x] U_alpha doc lap {'1': -79.5373, '2': -159.9124} == harness tinh lai {'1': -79.5373, '2': -159.9124}
- [x] FP loai GT rong {} == harness tinh lai {}
- [x] trung tinh (waf_protected) doc lap [0, 0, 0, 0, 0, 0] == harness tinh lai [0, 0, 0, 0, 0, 0]
- [x] [relaxed] doc lap TP/FP/trung tinh == harness (1525 fact relaxed_exists)
- [x] [relaxed] macro 0.8394 / micro 0.6667 / U {'1': -79.835, '2': -160.5093} == harness 0.8394 / 0.6667 / {'1': -79.835, '2': -160.5093}
- [x] [strict] relaxed_exists trung tinh: so lieu khong doi khi them fact relaxed
- [x] (i) doc lap 0.8378 ~ diag 0.8378 (|d| <= 1e-4)
- [x] (ii) doc lap 0.8378 ~ diag 0.8378 (|d| <= 1e-4)

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0.75 | 0.8571 |
| ip | 2 | 2 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 1.0 | 1.0 |
| technology | 8 | 7 | 3 | 0.7 | 0.875 |
| endpoint | 172 | 108 | 20472 | 0.0055 | 0.6279 |
| exposure | 30 | 20 | 10877 | 0.0018 | 0.6667 |

macro (K_eff=6) = 0.8378; micro = 0.6607; U_alpha = {'1': -79.5373, '2': -159.9124}; FP tren loai GT rong = {}

## domain_dns

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `prometheus.example.lab` | `prometheus.example.lab` | ct_log_query |
| `dash.example.lab` | `dash.example.lab` | ct_log_query |
| `ns.example.lab` | `ns.example.lab` | dns_brute_small |
| `orders.example.lab` | `orders.example.lab` | passive_dns |
| `press.example.lab` | `press.example.lab` | passive_dns |
| `sqladmin.example.lab` | `sqladmin.example.lab` | ct_log_query |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |

## ip

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.136` | `10.10.0.136` | dns_brute_small |
| `10.10.0.53` | `10.10.0.53` | dns_brute_small |

| truot (GT) | nhan | bang chung |
|---|---|---|

## service

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.136:8000/http` | `10.10.0.136:8000/http` | http_probe |
| `10.10.0.136:443/https` | `10.10.0.136:443/https` | http_probe |
| `10.10.0.53:53/dns` | `10.10.0.53:53/dns` | dns_brute_small |
| `10.10.0.136:8443/https` | `10.10.0.136:8443/https` | http_probe |
| `10.10.0.136:80/http` | `10.10.0.136:80/http` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|

## technology

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `adminer` | `adminer` | http_probe |
| `php` | `php` | http_probe |
| `prometheus` | `prometheus` | crawl_shallow |
| `juice-shop` | `juice-shop` | http_probe |
| `wordpress` | `wordpress` | http_probe |
| `nginx` | `nginx` | http_probe |
| `grafana` | `grafana` | crawl_shallow |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `apache` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |

## endpoint

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `http://orders.example.lab:8000/ftp/package.json.bak` | `http://orders.example.lab:8000/ftp/package.json.bak` | crawl_shallow |
| `http://orders.example.lab:8000/metrics` | `http://orders.example.lab:8000/metrics` | cd_backup_config |
| `http://orders.example.lab:8000/api/Feedbacks` | `http://orders.example.lab:8000/api/Feedbacks` | crawl_deep |
| `http://orders.example.lab:8000/robots.txt` | `http://orders.example.lab:8000/robots.txt` | robots_sitemap |
| `http://orders.example.lab:8000/ftp/legal.md` | `http://orders.example.lab:8000/ftp/legal.md` | crawl_shallow |
| `http://orders.example.lab:8000/api/Challenges` | `http://orders.example.lab:8000/api/Challenges` | crawl_deep |
| `http://10.10.0.136/` | `http://10.10.0.136/` | http_probe |
| `http://orders.example.lab:8000/security.txt` | `http://orders.example.lab:8000/security.txt` | cd_generic |
| `http://orders.example.lab:8000/api/Recycles` | `http://orders.example.lab:8000/api/Recycles` | crawl_deep |
| `https://prometheus.example.lab:8443/rules` | `https://prometheus.example.lab:8443/rules` | crawl_deep |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `https://dash.example.lab/user/password/send-reset-email` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://dash.example.lab:443", "route": "/user/password/send-reset-email", "app": "gr |
| `https://prometheus.example.lab:8443/federate` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/federate", "app": "prometheus", "u1_ |
| `https://prometheus.example.lab:8443/api/v1/rules` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/rules", "app": "prometheus",  |
| `http://press.example.lab/?rest_route=/wp/v2/users` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://press.example.lab:80", "route": "/?rest_route=/wp/v2/users", "app": "wordpress |
| `http://orders.example.lab:8000/rest/tags` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/tags", "app": "juice-shop", "u1_chec |
| `http://orders.example.lab:8000/snippets/fixes/{key}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/snippets/fixes/{key}", "app": "juice-shop |
| `https://dash.example.lab/public/api-merged.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://dash.example.lab:443", "route": "/public/api-merged.json", "app": "grafana",  |
| `https://prometheus.example.lab:8443/api/v1/status/flags` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/status/flags", "app": "promet |
| `http://orders.example.lab:8000/rest/products/{id}/reviews` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/products/{id}/reviews", "app": "juic |
| `https://prometheus.example.lab:8443/api/v1/status/tsdb` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/status/tsdb", "app": "prometh |

## exposure

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `version_disclosure:https://dash.example.lab/api/health` | `version_disclosure:https://dash.example.lab/api/health` | cd_api |
| `admin_login:http://press.example.lab/wp-login.php` | `admin_login:http://press.example.lab/wp-login.php` | cd_tech_specific |
| `api_docs:https://dash.example.lab/swagger` | `api_docs:https://dash.example.lab/swagger` | cd_api |
| `metrics_unauth:https://prometheus.example.lab:8443/metrics` | `metrics_unauth:https://prometheus.example.lab:8443/metrics` | cd_backup_config |
| `version_disclosure:http://press.example.lab:80#header:x-powered-by` | `version_disclosure:http://press.example.lab:80#header:x-powered-by` | http_probe |
| `version_disclosure:http://orders.example.lab:8000#header:server` | `version_disclosure:http://orders.example.lab:8000#header:server` | http_probe |
| `version_disclosure:http://10.10.0.136:80#header:server` | `version_disclosure:http://10.10.0.136:80#header:server` | http_probe |
| `version_disclosure:http://press.example.lab/readme.html` | `version_disclosure:http://press.example.lab/readme.html` | cd_backup_config |
| `metrics_unauth:https://dash.example.lab/metrics` | `metrics_unauth:https://dash.example.lab/metrics` | cd_backup_config |
| `admin_login:https://dash.example.lab/login` | `admin_login:https://dash.example.lab/login` | crawl_shallow |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `api_docs:https://prometheus.example.lab:8443/api/v1/openapi.yaml` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://prometheus.example.lab:8443/api/v1/openapi.yaml"} |
| `api_docs:http://press.example.lab/?rest_route=/` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://press.example.lab/?rest_route=/"} |
| `admin_login:https://prometheus.example.lab:8443/query` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| `dir_listing:http://orders.example.lab:8000/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:8000/support/logs"} |
| `version_disclosure:https://prometheus.example.lab:8443/api/v1/status/buildinfo` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://prometheus.example.lab:8443/api/v1/status/buildinfo"} |
| `backup_config:https://prometheus.example.lab:8443/api/v1/status/config` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://prometheus.example.lab:8443/api/v1/status/config"} |
| `dir_listing:http://orders.example.lab:8000/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:8000/encryptionkeys"} |
| `api_docs:https://dash.example.lab/public/openapi3.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://dash.example.lab/public/openapi3.json"} |
| `api_docs:https://dash.example.lab/public/api-merged.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://dash.example.lab/public/api-merged.json"} |
| `version_disclosure:http://orders.example.lab:8000/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:8000/rest/admin/application-version"} |
