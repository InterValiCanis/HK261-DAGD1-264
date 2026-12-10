# Kiem tra cong thuc tran doc lap - t03-s2

ok = True

- [x] domain_dns: doc lap 6/7 == lib 6/7
- [x] domain_dns: tong = tim thay + truot (7 = 6 + 1)
- [x] domain_dns: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] domain_dns: moi muc nhan trong diag deu la muc truot that
- [x] ip: doc lap 4/4 == lib 4/4
- [x] ip: tong = tim thay + truot (4 = 4 + 0)
- [x] ip: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] ip: moi muc nhan trong diag deu la muc truot that
- [x] service: doc lap 5/5 == lib 5/5
- [x] service: tong = tim thay + truot (5 = 5 + 0)
- [x] service: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] service: moi muc nhan trong diag deu la muc truot that
- [x] technology: doc lap 4/5 == lib 4/5
- [x] technology: tong = tim thay + truot (5 = 4 + 1)
- [x] technology: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] technology: moi muc nhan trong diag deu la muc truot that
- [x] endpoint: doc lap 66/154 == lib 66/154
- [x] endpoint: tong = tim thay + truot (154 = 66 + 88)
- [x] endpoint: truot = tong nhan (88 = 88), khong muc thieu nhan
- [x] endpoint: moi muc nhan trong diag deu la muc truot that
- [x] exposure: doc lap 6/19 == lib 6/19
- [x] exposure: tong = tim thay + truot (19 = 6 + 13)
- [x] exposure: truot = tong nhan (13 = 13), khong muc thieu nhan
- [x] exposure: moi muc nhan trong diag deu la muc truot that
- [x] macro doc lap (K_eff=6) 0.7336 ~ lib 0.7336 (|d| <= 1e-4)
- [x] domain_dns: FP doc lap 2 == harness tinh lai 2; precision 0.75 == 0.75
- [x] ip: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] service: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] technology: FP doc lap 1 == harness tinh lai 1; precision 0.8 == 0.8
- [x] endpoint: FP doc lap 115 == harness tinh lai 115; precision 0.3646 == 0.3646
- [x] exposure: FP doc lap 27 == harness tinh lai 27; precision 0.1818 == 0.1818
- [x] K_eff 6 == harness tinh lai 6; micro 0.4691 == 0.4691
- [x] U_alpha doc lap {'1': 0.2913, '2': -0.1509} == harness tinh lai {'1': 0.2913, '2': -0.1509}
- [x] FP loai GT rong {} == harness tinh lai {}
- [x] trung tinh (waf_protected) doc lap [0, 0, 0, 0, 0, 0] == harness tinh lai [0, 0, 0, 0, 0, 0]
- [x] [relaxed] doc lap TP/FP/trung tinh == harness (487 fact relaxed_exists)
- [x] [relaxed] macro 0.7363 / micro 0.4804 / U {'1': -0.1861, '2': -1.1086} == harness 0.7363 / 0.4804 / {'1': -0.1861, '2': -1.1086}
- [x] [strict] relaxed_exists trung tinh: so lieu khong doi khi them fact relaxed
- [x] (i) doc lap 0.7535 ~ diag 0.7535 (|d| <= 1e-4)
- [x] (ii) doc lap 0.7535 ~ diag 0.7535 (|d| <= 1e-4)

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0.75 | 0.8571 |
| ip | 4 | 4 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 1.0 | 1.0 |
| technology | 5 | 4 | 1 | 0.8 | 0.8 |
| endpoint | 154 | 66 | 115 | 0.3646 | 0.4286 |
| exposure | 19 | 6 | 27 | 0.1818 | 0.3158 |

macro (K_eff=6) = 0.7336; micro = 0.4691; U_alpha = {'1': 0.2913, '2': -0.1509}; FP tren loai GT rong = {}

## domain_dns

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `storage.example.lab` | `storage.example.lab` | passive_dns |
| `objects-admin.example.lab` | `objects-admin.example.lab` | passive_dns |
| `shop.example.lab` | `shop.example.lab` | passive_dns |
| `grafana.example.lab` | `grafana.example.lab` | ct_log_query |
| `ns.example.lab` | `ns.example.lab` | dns_brute_small |
| `tsdb.example.lab` | `tsdb.example.lab` | passive_dns |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |

## ip

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.77` | `10.10.0.77` | dns_brute_small |
| `10.10.0.53` | `10.10.0.53` | dns_brute_small |
| `10.10.0.90` | `10.10.0.90` | dns_brute_small |
| `10.10.0.41` | `10.10.0.41` | dns_brute_small |

| truot (GT) | nhan | bang chung |
|---|---|---|

## service

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.77:80/http` | `10.10.0.77:80/http` | http_probe |
| `10.10.0.90:3000/http` | `10.10.0.90:3000/http` | http_probe |
| `10.10.0.41:9090/http` | `10.10.0.41:9090/http` | http_probe |
| `10.10.0.53:53/dns` | `10.10.0.53:53/dns` | dns_brute_small |
| `10.10.0.77:443/https` | `10.10.0.77:443/https` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|

## technology

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `prometheus` | `prometheus` | crawl_shallow |
| `juice-shop` | `juice-shop` | http_probe |
| `minio` | `minio` | http_probe |
| `grafana` | `grafana` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `caddy` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |

## endpoint

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `http://shop.example.lab:3000/ftp/package-lock.json.bak` | `http://shop.example.lab:3000/ftp/package-lock.json.bak` | crawl_shallow |
| `http://shop.example.lab:3000/api/Users` | `http://shop.example.lab:3000/api/Users` | crawl_deep |
| `http://shop.example.lab:3000/api/BasketItems` | `http://shop.example.lab:3000/api/BasketItems` | crawl_deep |
| `http://shop.example.lab:3000/api/SecurityAnswers` | `http://shop.example.lab:3000/api/SecurityAnswers` | crawl_deep |
| `http://shop.example.lab:3000/api/Deliverys` | `http://shop.example.lab:3000/api/Deliverys` | crawl_deep |
| `http://shop.example.lab:3000/ftp` | `http://shop.example.lab:3000/ftp` | crawl_shallow |
| `http://shop.example.lab:3000/rest/memories` | `http://shop.example.lab:3000/rest/memories` | crawl_deep |
| `http://shop.example.lab:3000/ftp/quarantine/juicy_malware_macos_64.url` | `http://shop.example.lab:3000/ftp/quarantine/juicy_malware_macos_64.url` | crawl_deep |
| `http://shop.example.lab:3000/rest/saveLoginIp` | `http://shop.example.lab:3000/rest/saveLoginIp` | crawl_deep |
| `http://tsdb.example.lab:9090/config` | `http://tsdb.example.lab:9090/config` | crawl_deep |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `http://tsdb.example.lab:9090/-/quit` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/-/quit", "app": "prometheus", "u1_check": { |
| `http://tsdb.example.lab:9090/api/v1/status/walreplay` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/status/walreplay", "app": "prometheu |
| `http://shop.example.lab:3000/support/logs/access.log.{date}` | unclassified | {"cause_lib": "khong_ro", "origin": "http://shop.example.lab:3000", "route": "/support/logs/access.log.{date}", "app": "juice-shop", "u1_check": {"oracle_label" |
| `https://grafana.example.lab/healthz` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/healthz", "app": "grafana", "u1_check": {"oracle_label": "exi |
| `http://tsdb.example.lab:9090/api/v1/targets` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/targets", "app": "prometheus", "u1_c |
| `http://shop.example.lab:3000/rest/products/{id}/reviews` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/products/{id}/reviews", "app": "juice- |
| `http://shop.example.lab:3000/rest/web3/nftUnlocked` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/web3/nftUnlocked", "app": "juice-shop" |
| `http://objects-admin.example.lab/api/v1/buckets` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://objects-admin.example.lab:80", "route": "/api/v1/buckets", "app": "minio", "u1 |
| `http://tsdb.example.lab:9090/-/healthy` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/-/healthy", "app": "prometheus", "u1_check" |
| `https://grafana.example.lab/api/search` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/search", "app": "grafana", "u1_check": {"oracle_label": " |

## exposure

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `metrics_unauth:http://shop.example.lab:3000/metrics` | `metrics_unauth:http://shop.example.lab:3000/metrics` | cd_backup_config |
| `api_docs:http://shop.example.lab:3000/api-docs` | `api_docs:http://shop.example.lab:3000/api-docs` | crawl_deep |
| `version_disclosure:https://grafana.example.lab/api/health` | `version_disclosure:https://grafana.example.lab/api/health` | cd_api |
| `dir_listing:http://shop.example.lab:3000/ftp` | `dir_listing:http://shop.example.lab:3000/ftp` | crawl_shallow |
| `metrics_unauth:http://tsdb.example.lab:9090/metrics` | `metrics_unauth:http://tsdb.example.lab:9090/metrics` | cd_backup_config |
| `dir_listing:http://shop.example.lab:3000/ftp/quarantine` | `dir_listing:http://shop.example.lab:3000/ftp/quarantine` | crawl_shallow |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `metrics_unauth:https://grafana.example.lab/metrics` | U2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/metrics"} |
| `api_docs:https://grafana.example.lab/public/api-merged.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/public/api-merged.json"} |
| `api_docs:https://grafana.example.lab/public/openapi3.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/public/openapi3.json"} |
| `backup_config:http://tsdb.example.lab:9090/api/v1/status/config` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://tsdb.example.lab:9090/api/v1/status/config"} |
| `api_docs:https://grafana.example.lab/swagger` | U2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/swagger"} |
| `admin_login:http://tsdb.example.lab:9090/query` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| `api_docs:http://tsdb.example.lab:9090/api/v1/openapi.yaml` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://tsdb.example.lab:9090/api/v1/openapi.yaml"} |
| `dir_listing:http://shop.example.lab:3000/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://shop.example.lab:3000/support/logs"} |
| `dir_listing:http://shop.example.lab:3000/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://shop.example.lab:3000/encryptionkeys"} |
| `admin_login:https://grafana.example.lab/login` | U2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/login"} |
