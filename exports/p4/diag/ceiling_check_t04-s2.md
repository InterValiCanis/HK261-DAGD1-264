# Kiem tra cong thuc tran doc lap - t04-s2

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
- [x] technology: doc lap 6/7 == lib 6/7
- [x] technology: tong = tim thay + truot (7 = 6 + 1)
- [x] technology: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] technology: moi muc nhan trong diag deu la muc truot that
- [x] endpoint: doc lap 125/208 == lib 125/208
- [x] endpoint: tong = tim thay + truot (208 = 125 + 83)
- [x] endpoint: truot = tong nhan (83 = 83), khong muc thieu nhan
- [x] endpoint: moi muc nhan trong diag deu la muc truot that
- [x] exposure: doc lap 18/29 == lib 18/29
- [x] exposure: tong = tim thay + truot (29 = 18 + 11)
- [x] exposure: truot = tong nhan (11 = 11), khong muc thieu nhan
- [x] exposure: moi muc nhan trong diag deu la muc truot that
- [x] macro doc lap (K_eff=6) 0.8227 ~ lib 0.8227 (|d| <= 1e-4)
- [x] domain_dns: FP doc lap 2 == harness tinh lai 2; precision 0.75 == 0.75
- [x] ip: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] service: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] technology: FP doc lap 3 == harness tinh lai 3; precision 0.6667 == 0.6667
- [x] endpoint: FP doc lap 5057 == harness tinh lai 5057; precision 0.0253 == 0.0253
- [x] exposure: FP doc lap 1423 == harness tinh lai 1423; precision 0.0159 == 0.0159
- [x] K_eff 6 == harness tinh lai 6; micro 0.6279 == 0.6279
- [x] U_alpha doc lap {'1': -11.5266, '2': -23.8759} == harness tinh lai {'1': -11.5266, '2': -23.8759}
- [x] FP loai GT rong {} == harness tinh lai {}
- [x] trung tinh (waf_protected) doc lap [0, 0, 0, 0, 0, 0] == harness tinh lai [0, 0, 0, 0, 0, 0]
- [x] [relaxed] doc lap TP/FP/trung tinh == harness (1722 fact relaxed_exists)
- [x] [relaxed] macro 0.8242 / micro 0.6343 / U {'1': -12.6496, '2': -26.1235} == harness 0.8242 / 0.6343 / {'1': -12.6496, '2': -26.1235}
- [x] [strict] relaxed_exists trung tinh: so lieu khong doi khi them fact relaxed
- [x] (i) doc lap 0.8227 ~ diag 0.8227 (|d| <= 1e-4)
- [x] (ii) doc lap 0.8227 ~ diag 0.8227 (|d| <= 1e-4)

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0.75 | 0.8571 |
| ip | 2 | 2 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 1.0 | 1.0 |
| technology | 7 | 6 | 3 | 0.6667 | 0.8571 |
| endpoint | 208 | 125 | 5057 | 0.0253 | 0.601 |
| exposure | 29 | 18 | 1423 | 0.0159 | 0.6207 |

macro (K_eff=6) = 0.8227; micro = 0.6279; U_alpha = {'1': -11.5266, '2': -23.8759}; FP tren loai GT rong = {}

## domain_dns

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `alerting.example.lab` | `alerting.example.lab` | ct_log_query |
| `blog.example.lab` | `blog.example.lab` | ct_log_query |
| `mysql-admin.example.lab` | `mysql-admin.example.lab` | passive_dns |
| `grafana.example.lab` | `grafana.example.lab` | ct_log_query |
| `ns.example.lab` | `ns.example.lab` | dns_brute_small |
| `orders.example.lab` | `orders.example.lab` | passive_dns |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |

## ip

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.53` | `10.10.0.53` | dns_brute_small |
| `10.10.0.48` | `10.10.0.48` | dns_brute_small |

| truot (GT) | nhan | bang chung |
|---|---|---|

## service

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.48:80/http` | `10.10.0.48:80/http` | http_probe |
| `10.10.0.48:3000/http` | `10.10.0.48:3000/http` | http_probe |
| `10.10.0.53:53/dns` | `10.10.0.53:53/dns` | dns_brute_small |
| `10.10.0.48:443/https` | `10.10.0.48:443/https` | http_probe |
| `10.10.0.48:8081/http` | `10.10.0.48:8081/http` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|

## technology

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `prometheus` | `prometheus` | crawl_shallow |
| `juice-shop` | `juice-shop` | http_probe |
| `wordpress` | `wordpress` | http_probe |
| `nginx` | `nginx` | http_probe |
| `phpmyadmin` | `phpmyadmin` | http_probe |
| `grafana` | `grafana` | crawl_shallow |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `apache` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |

## endpoint

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `http://orders.example.lab:3000/api/Deliverys` | `http://orders.example.lab:3000/api/Deliverys` | crawl_deep |
| `http://orders.example.lab:3000/rest/user/authentication-details` | `http://orders.example.lab:3000/rest/user/authentication-details` | crawl_deep |
| `http://orders.example.lab:3000/ftp/coupons_2013.md.bak` | `http://orders.example.lab:3000/ftp/coupons_2013.md.bak` | crawl_shallow |
| `http://mysql-admin.example.lab:8081/templates` | `http://mysql-admin.example.lab:8081/templates` | cd_backup_config |
| `https://grafana.example.lab/healthz` | `https://grafana.example.lab/healthz` | cd_generic |
| `https://alerting.example.lab/` | `https://alerting.example.lab/` | http_probe |
| `http://mysql-admin.example.lab:8081/index.php` | `http://mysql-admin.example.lab:8081/index.php` | cd_generic |
| `http://orders.example.lab:3000/rest/user/whoami` | `http://orders.example.lab:3000/rest/user/whoami` | crawl_deep |
| `https://grafana.example.lab/api/snapshots` | `https://grafana.example.lab/api/snapshots` | cd_api |
| `https://blog.example.lab/wp-login.php` | `https://blog.example.lab/wp-login.php` | crawl_deep |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `http://orders.example.lab:3000/api/Products/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/api/Products/{id}", "app": "juice-shop",  |
| `http://orders.example.lab:3000/rest/passkey/register-options` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/passkey/register-options", "app": "j |
| `https://alerting.example.lab/api/v1/alertmanagers` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/alertmanagers", "app": "promethe |
| `https://blog.example.lab/wp-json/oembed/1.0` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/oembed/1.0", "app": "wordpress", "u |
| `https://alerting.example.lab/federate` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/federate", "app": "prometheus", "u1_che |
| `https://alerting.example.lab/api/v1/targets/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/targets/metadata", "app": "prome |
| `https://alerting.example.lab/api/v1/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/metadata", "app": "prometheus",  |
| `https://alerting.example.lab/api/v1/status/walreplay` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/status/walreplay", "app": "prome |
| `https://blog.example.lab/wp-json/wp/v2/tags` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/tags", "app": "wordpress", "u |
| `http://orders.example.lab:3000/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/this/page/is/hidden/behind/an/incredibly/ |

## exposure

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `metrics_unauth:https://grafana.example.lab/metrics` | `metrics_unauth:https://grafana.example.lab/metrics` | cd_backup_config |
| `admin_login:http://mysql-admin.example.lab:8081/` | `admin_login:http://mysql-admin.example.lab:8081/` | http_probe |
| `version_disclosure:http://mysql-admin.example.lab:8081/package.json` | `version_disclosure:http://mysql-admin.example.lab:8081/package.json` | cd_generic |
| `api_docs:https://grafana.example.lab/swagger` | `api_docs:https://grafana.example.lab/swagger` | cd_api |
| `version_disclosure:https://blog.example.lab/readme.html` | `version_disclosure:https://blog.example.lab/readme.html` | cd_backup_config |
| `version_disclosure:http://mysql-admin.example.lab:8081/ChangeLog` | `version_disclosure:http://mysql-admin.example.lab:8081/ChangeLog` | cd_generic |
| `admin_login:https://grafana.example.lab/login` | `admin_login:https://grafana.example.lab/login` | crawl_shallow |
| `admin_login:https://blog.example.lab/wp-login.php` | `admin_login:https://blog.example.lab/wp-login.php` | crawl_deep |
| `metrics_unauth:http://orders.example.lab:3000/metrics` | `metrics_unauth:http://orders.example.lab:3000/metrics` | cd_backup_config |
| `dir_listing:http://orders.example.lab:3000/ftp` | `dir_listing:http://orders.example.lab:3000/ftp` | crawl_shallow |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `api_docs:https://alerting.example.lab/api/v1/openapi.yaml` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://alerting.example.lab/api/v1/openapi.yaml"} |
| `api_docs:https://grafana.example.lab/public/api-merged.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/public/api-merged.json"} |
| `api_docs:https://grafana.example.lab/public/openapi3.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/public/openapi3.json"} |
| `version_disclosure:http://orders.example.lab:3000/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:3000/rest/admin/application-version"} |
| `backup_config:https://alerting.example.lab/api/v1/status/config` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://alerting.example.lab/api/v1/status/config"} |
| `version_disclosure:http://mysql-admin.example.lab:8081/composer.json` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| `admin_login:https://alerting.example.lab/query` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| `api_docs:https://blog.example.lab/wp-json` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| `dir_listing:http://orders.example.lab:3000/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:3000/support/logs"} |
| `dir_listing:http://orders.example.lab:3000/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:3000/encryptionkeys"} |
