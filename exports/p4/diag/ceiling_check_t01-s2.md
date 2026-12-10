# Kiem tra cong thuc tran doc lap - t01-s2

ok = True

- [x] domain_dns: doc lap 6/7 == lib 6/7
- [x] domain_dns: tong = tim thay + truot (7 = 6 + 1)
- [x] domain_dns: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] domain_dns: moi muc nhan trong diag deu la muc truot that
- [x] ip: doc lap 3/3 == lib 3/3
- [x] ip: tong = tim thay + truot (3 = 3 + 0)
- [x] ip: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] ip: moi muc nhan trong diag deu la muc truot that
- [x] service: doc lap 7/7 == lib 7/7
- [x] service: tong = tim thay + truot (7 = 7 + 0)
- [x] service: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] service: moi muc nhan trong diag deu la muc truot that
- [x] technology: doc lap 5/6 == lib 5/6
- [x] technology: tong = tim thay + truot (6 = 5 + 1)
- [x] technology: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] technology: moi muc nhan trong diag deu la muc truot that
- [x] endpoint: doc lap 62/132 == lib 62/132
- [x] endpoint: tong = tim thay + truot (132 = 62 + 70)
- [x] endpoint: truot = tong nhan (70 = 70), khong muc thieu nhan
- [x] endpoint: moi muc nhan trong diag deu la muc truot that
- [x] exposure: doc lap 7/18 == lib 7/18
- [x] exposure: tong = tim thay + truot (18 = 7 + 11)
- [x] exposure: truot = tong nhan (11 = 11), khong muc thieu nhan
- [x] exposure: moi muc nhan trong diag deu la muc truot that
- [x] macro doc lap (K_eff=6) 0.7582 ~ lib 0.7582 (|d| <= 1e-4)
- [x] domain_dns: FP doc lap 2 == harness tinh lai 2; precision 0.75 == 0.75
- [x] ip: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] service: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] technology: FP doc lap 1 == harness tinh lai 1; precision 0.8333 == 0.8333
- [x] endpoint: FP doc lap 49 == harness tinh lai 49; precision 0.5586 == 0.5586
- [x] exposure: FP doc lap 8 == harness tinh lai 8; precision 0.4667 == 0.4667
- [x] K_eff 6 == harness tinh lai 6; micro 0.5202 == 0.5202
- [x] U_alpha doc lap {'1': 0.5468, '2': 0.3355} == harness tinh lai {'1': 0.5468, '2': 0.3355}
- [x] FP loai GT rong {} == harness tinh lai {}
- [x] trung tinh (waf_protected) doc lap [0, 0, 0, 0, 0, 0] == harness tinh lai [0, 0, 0, 0, 0, 0]
- [x] [relaxed] doc lap TP/FP/trung tinh == harness (271 fact relaxed_exists)
- [x] [relaxed] macro 0.7603 / micro 0.5275 / U {'1': 0.2396, '2': -0.281} == harness 0.7603 / 0.5275 / {'1': 0.2396, '2': -0.281}
- [x] [strict] relaxed_exists trung tinh: so lieu khong doi khi them fact relaxed
- [x] (i) doc lap 0.7582 ~ diag 0.7582 (|d| <= 1e-4)
- [x] (ii) doc lap 0.7582 ~ diag 0.7582 (|d| <= 1e-4)

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0.75 | 0.8571 |
| ip | 3 | 3 | 0 | 1.0 | 1.0 |
| service | 7 | 7 | 0 | 1.0 | 1.0 |
| technology | 6 | 5 | 1 | 0.8333 | 0.8333 |
| endpoint | 132 | 62 | 49 | 0.5586 | 0.4697 |
| exposure | 18 | 7 | 8 | 0.4667 | 0.3889 |

macro (K_eff=6) = 0.7582; micro = 0.5202; U_alpha = {'1': 0.5468, '2': 0.3355}; FP tren loai GT rong = {}

## domain_dns

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `scrape.example.lab` | `scrape.example.lab` | ct_log_query |
| `bucket.example.lab` | `bucket.example.lab` | passive_dns |
| `example.lab` | `example.lab` | ct_log_query |
| `ns.example.lab` | `ns.example.lab` | dns_brute_small |
| `orders.example.lab` | `orders.example.lab` | ct_log_query |
| `site.example.lab` | `site.example.lab` | ct_log_query |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `storage-admin.example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |

## ip

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.53` | `10.10.0.53` | dns_brute_small |
| `10.10.0.67` | `10.10.0.67` | dns_brute_small |
| `10.10.0.165` | `10.10.0.165` | dns_brute_small |

| truot (GT) | nhan | bang chung |
|---|---|---|

## service

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.165:8443/https` | `10.10.0.165:8443/https` | http_probe |
| `10.10.0.67:9000/http` | `10.10.0.67:9000/http` | http_probe |
| `10.10.0.53:53/dns` | `10.10.0.53:53/dns` | dns_brute_small |
| `10.10.0.67:9001/http` | `10.10.0.67:9001/http` | http_probe |
| `10.10.0.165:443/https` | `10.10.0.165:443/https` | http_probe |
| `10.10.0.165:8080/http` | `10.10.0.165:8080/http` | http_probe |
| `10.10.0.165:80/http` | `10.10.0.165:80/http` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|

## technology

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `prometheus` | `prometheus` | crawl_shallow |
| `juice-shop` | `juice-shop` | http_probe |
| `minio` | `minio` | http_probe |
| `nginx` | `nginx` | http_probe |
| `modsecurity-crs` | `modsecurity-crs` | crawl_shallow |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `traefik` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |

## endpoint

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `https://scrape.example.lab:8443/service-discovery` | `https://scrape.example.lab:8443/service-discovery` | crawl_deep |
| `https://orders.example.lab/api/Quantitys` | `https://orders.example.lab/api/Quantitys` | crawl_deep |
| `https://orders.example.lab/api/BasketItems` | `https://orders.example.lab/api/BasketItems` | crawl_deep |
| `https://orders.example.lab/rest/image-captcha` | `https://orders.example.lab/rest/image-captcha` | crawl_deep |
| `https://scrape.example.lab:8443/alerts` | `https://scrape.example.lab:8443/alerts` | crawl_deep |
| `https://scrape.example.lab:8443/debug/pprof` | `https://scrape.example.lab:8443/debug/pprof` | cd_tech_specific |
| `https://orders.example.lab/ftp/quarantine/juicy_malware_linux_arm_64.url` | `https://orders.example.lab/ftp/quarantine/juicy_malware_linux_arm_64.url` | crawl_deep |
| `https://orders.example.lab/robots.txt` | `https://orders.example.lab/robots.txt` | robots_sitemap |
| `https://orders.example.lab/api/Products` | `https://orders.example.lab/api/Products` | crawl_deep |
| `https://orders.example.lab/video` | `https://orders.example.lab/video` | cd_generic |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `http://10.10.0.165:8080/api/tcp/routers` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/api/tcp/routers", "app": "traefik", "u1_check": {"oracle_label" |
| `https://scrape.example.lab:8443/federate` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/federate", "app": "prometheus", "u1_chec |
| `https://orders.example.lab/.well-known/passkey-endpoints` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/.well-known/passkey-endpoints", "app": "j |
| `https://scrape.example.lab:8443/api/v1/status/walreplay` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/status/walreplay", "app": "promet |
| `https://scrape.example.lab:8443/-/reload` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/-/reload", "app": "prometheus", "u1_chec |
| `https://scrape.example.lab:8443/api/v1/status/config` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/status/config", "app": "prometheu |
| `https://orders.example.lab/support/logs` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/support/logs", "app": "juice-shop", "u1_c |
| `https://orders.example.lab/rest/products/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/products/search", "app": "juice-shop |
| `https://orders.example.lab/api/Addresss/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/api/Addresss/{id}", "app": "juice-shop",  |
| `https://scrape.example.lab:8443/-/healthy` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/-/healthy", "app": "prometheus", "u1_che |

## exposure

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `metrics_unauth:https://orders.example.lab/metrics` | `metrics_unauth:https://orders.example.lab/metrics` | cd_backup_config |
| `metrics_unauth:https://scrape.example.lab:8443/metrics` | `metrics_unauth:https://scrape.example.lab:8443/metrics` | cd_backup_config |
| `dir_listing:https://orders.example.lab/ftp/quarantine` | `dir_listing:https://orders.example.lab/ftp/quarantine` | crawl_shallow |
| `api_docs:https://orders.example.lab/api-docs` | `api_docs:https://orders.example.lab/api-docs` | crawl_deep |
| `version_disclosure:https://example.lab:443#header:server` | `version_disclosure:https://example.lab:443#header:server` | http_probe |
| `version_disclosure:https://site.example.lab:443#header:server` | `version_disclosure:https://site.example.lab:443#header:server` | http_probe |
| `dir_listing:https://orders.example.lab/ftp` | `dir_listing:https://orders.example.lab/ftp` | crawl_shallow |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `dir_listing:https://orders.example.lab/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://orders.example.lab/encryptionkeys"} |
| `dir_listing:https://orders.example.lab/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://orders.example.lab/support/logs"} |
| `backup_config:https://scrape.example.lab:8443/api/v1/status/config` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://scrape.example.lab:8443/api/v1/status/config"} |
| `admin_login:https://scrape.example.lab:8443/query` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| `api_docs:https://scrape.example.lab:8443/api/v1/openapi.yaml` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://scrape.example.lab:8443/api/v1/openapi.yaml"} |
| `version_disclosure:https://orders.example.lab/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://orders.example.lab/rest/admin/application-version"} |
| `backup_config:http://10.10.0.165:8080/api/rawdata` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://10.10.0.165:8080/api/rawdata"} |
| `admin_login:http://10.10.0.165:8080/dashboard` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://10.10.0.165:8080/dashboard"} |
| `version_disclosure:https://scrape.example.lab:8443/api/v1/status/buildinfo` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://scrape.example.lab:8443/api/v1/status/buildinfo"} |
| `admin_login:http://storage-admin.example.lab:9001/` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://storage-admin.example.lab:9001/"} |
