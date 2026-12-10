# Kiem tra cong thuc tran doc lap - t01-s1

ok = True

- [x] domain_dns: doc lap 5/7 == lib 5/7
- [x] domain_dns: tong = tim thay + truot (7 = 5 + 2)
- [x] domain_dns: truot = tong nhan (2 = 2), khong muc thieu nhan
- [x] domain_dns: moi muc nhan trong diag deu la muc truot that
- [x] ip: doc lap 3/4 == lib 3/4
- [x] ip: tong = tim thay + truot (4 = 3 + 1)
- [x] ip: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] ip: moi muc nhan trong diag deu la muc truot that
- [x] service: doc lap 4/6 == lib 4/6
- [x] service: tong = tim thay + truot (6 = 4 + 2)
- [x] service: truot = tong nhan (2 = 2), khong muc thieu nhan
- [x] service: moi muc nhan trong diag deu la muc truot that
- [x] technology: doc lap 4/6 == lib 4/6
- [x] technology: tong = tim thay + truot (6 = 4 + 2)
- [x] technology: truot = tong nhan (2 = 2), khong muc thieu nhan
- [x] technology: moi muc nhan trong diag deu la muc truot that
- [x] endpoint: doc lap 71/117 == lib 71/117
- [x] endpoint: tong = tim thay + truot (117 = 71 + 46)
- [x] endpoint: truot = tong nhan (46 = 46), khong muc thieu nhan
- [x] endpoint: moi muc nhan trong diag deu la muc truot that
- [x] exposure: doc lap 10/16 == lib 10/16
- [x] exposure: tong = tim thay + truot (16 = 10 + 6)
- [x] exposure: truot = tong nhan (6 = 6), khong muc thieu nhan
- [x] exposure: moi muc nhan trong diag deu la muc truot that
- [x] macro doc lap (K_eff=6) 0.6716 ~ lib 0.6716 (|d| <= 1e-4)
- [x] domain_dns: FP doc lap 2 == harness tinh lai 2; precision 0.7143 == 0.7143
- [x] ip: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] service: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] technology: FP doc lap 1 == harness tinh lai 1; precision 0.8 == 0.8
- [x] endpoint: FP doc lap 3367 == harness tinh lai 3367; precision 0.0207 == 0.0207
- [x] exposure: FP doc lap 469 == harness tinh lai 469; precision 0.0209 == 0.0209
- [x] K_eff 6 == harness tinh lai 6; micro 0.6218 == 0.6218
- [x] U_alpha doc lap {'1': -9.0855, '2': -18.8426} == harness tinh lai {'1': -9.0855, '2': -18.8426}
- [x] FP loai GT rong {} == harness tinh lai {}
- [x] trung tinh (waf_protected) doc lap [0, 0, 0, 0, 0, 0] == harness tinh lai [0, 0, 0, 0, 0, 0]
- [x] [relaxed] doc lap TP/FP/trung tinh == harness (241 fact relaxed_exists)
- [x] [relaxed] macro 0.6739 / micro 0.6319 / U {'1': -9.1283, '2': -18.9305} == harness 0.6739 / 0.6319 / {'1': -9.1283, '2': -18.9305}
- [x] [strict] relaxed_exists trung tinh: so lieu khong doi khi them fact relaxed
- [x] (i) doc lap 0.6716 ~ diag 0.6716 (|d| <= 1e-4)
- [x] (ii) doc lap 0.6716 ~ diag 0.6716 (|d| <= 1e-4)

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 5 | 2 | 0.7143 | 0.7143 |
| ip | 4 | 3 | 0 | 1.0 | 0.75 |
| service | 6 | 4 | 0 | 1.0 | 0.6667 |
| technology | 6 | 4 | 1 | 0.8 | 0.6667 |
| endpoint | 117 | 71 | 3367 | 0.0207 | 0.6068 |
| exposure | 16 | 10 | 469 | 0.0209 | 0.625 |

macro (K_eff=6) = 0.6716; micro = 0.6218; U_alpha = {'1': -9.0855, '2': -18.8426}; FP tren loai GT rong = {}

## domain_dns

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `home.example.lab` | `home.example.lab` | dns_brute_small |
| `example.lab` | `example.lab` | dns_brute_small |
| `metrics.example.lab` | `metrics.example.lab` | dns_brute_large |
| `ns.example.lab` | `ns.example.lab` | dns_brute_small |
| `store.example.lab` | `store.example.lab` | ct_log_query |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `objects.example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |
| `s3-console.example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |

## ip

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.237` | `10.10.0.237` | dns_brute_small |
| `10.10.0.53` | `10.10.0.53` | dns_brute_small |
| `10.10.0.208` | `10.10.0.208` | dns_brute_large |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `10.10.0.68` | M3 | {"cause_lib": "khong_ten_nao_phan_giai_toi_IP"} |

## service

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.237:80/http` | `10.10.0.237:80/http` | http_probe |
| `10.10.0.237:443/https` | `10.10.0.237:443/https` | http_probe |
| `10.10.0.53:53/dns` | `10.10.0.53:53/dns` | dns_brute_small |
| `10.10.0.208:3000/http` | `10.10.0.208:3000/http` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `10.10.0.68:9001/http` | M3 | {"cause_lib": "cong_khong_nam_trong_tap_quet"} |
| `10.10.0.68:9000/http` | M3 | {"cause_lib": "cong_khong_nam_trong_tap_quet"} |

## technology

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `juice-shop` | `juice-shop` | http_probe |
| `nginx` | `nginx` | http_probe |
| `grafana` | `grafana` | crawl_shallow |
| `modsecurity-crs` | `modsecurity-crs` | crawl_shallow |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `minio` | M3 | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": [{"rule": "M3_tech", "services": ["10.10.0.68:9000/http", "10.10.0.68:9001/http" |
| `traefik` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |

## endpoint

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `http://metrics.example.lab:3000/api/user` | `http://metrics.example.lab:3000/api/user` | cd_api |
| `http://metrics.example.lab:3000/api/snapshots` | `http://metrics.example.lab:3000/api/snapshots` | cd_api |
| `https://store.example.lab/api/Users` | `https://store.example.lab/api/Users` | crawl_deep |
| `https://store.example.lab/api/SecurityQuestions` | `https://store.example.lab/api/SecurityQuestions` | crawl_deep |
| `http://metrics.example.lab:3000/api/org` | `http://metrics.example.lab:3000/api/org` | crawl_deep |
| `https://store.example.lab/promotion` | `https://store.example.lab/promotion` | cd_generic |
| `https://store.example.lab/rest/image-captcha` | `https://store.example.lab/rest/image-captcha` | crawl_deep |
| `http://example.lab/index.html` | `http://example.lab/index.html` | cd_generic |
| `http://metrics.example.lab:3000/api/frontend/settings` | `http://metrics.example.lab:3000/api/frontend/settings` | crawl_deep |
| `http://metrics.example.lab:3000/api/users` | `http://metrics.example.lab:3000/api/users` | cd_api |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `https://store.example.lab/rest/web3/nftMintListen` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/web3/nftMintListen", "app": "juice-sh |
| `http://metrics.example.lab:3000/api/playlists` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/api/playlists", "app": "grafana", "u1_ch |
| `http://metrics.example.lab:3000/api/alertmanager/grafana/api/v2/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/api/alertmanager/grafana/api/v2/status", |
| `https://store.example.lab/support/logs/access.log.{date}` | unclassified | {"cause_lib": "khong_ro", "origin": "https://store.example.lab:443", "route": "/support/logs/access.log.{date}", "app": "juice-shop", "u1_check": {"oracle_label |
| `https://store.example.lab/api/Recycles/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Recycles/{id}", "app": "juice-shop", " |
| `http://objects.example.lab:9000/minio/health/cluster/read` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://objects.example.lab:9000", "route": "/minio/health/cluster/read", "app": "minio", "u1_check": {"o |
| `http://s3-console.example.lab:9001/api/v1/session` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://s3-console.example.lab:9001", "route": "/api/v1/session", "app": "minio", "u1_check": {"oracle_la |
| `https://store.example.lab/.well-known/passkey-endpoints` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/.well-known/passkey-endpoints", "app": "ju |
| `https://store.example.lab/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/this/page/is/hidden/behind/an/incredibly/h |
| `http://metrics.example.lab:3000/public/api-merged.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/public/api-merged.json", "app": "grafana |

## exposure

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `admin_login:http://metrics.example.lab:3000/login` | `admin_login:http://metrics.example.lab:3000/login` | crawl_shallow |
| `metrics_unauth:https://store.example.lab/metrics` | `metrics_unauth:https://store.example.lab/metrics` | cd_backup_config |
| `api_docs:https://store.example.lab/api-docs` | `api_docs:https://store.example.lab/api-docs` | crawl_deep |
| `version_disclosure:http://example.lab:80#header:server` | `version_disclosure:http://example.lab:80#header:server` | http_probe |
| `api_docs:http://metrics.example.lab:3000/swagger` | `api_docs:http://metrics.example.lab:3000/swagger` | cd_api |
| `dir_listing:https://store.example.lab/ftp` | `dir_listing:https://store.example.lab/ftp` | crawl_shallow |
| `dir_listing:https://store.example.lab/ftp/quarantine` | `dir_listing:https://store.example.lab/ftp/quarantine` | crawl_shallow |
| `version_disclosure:http://home.example.lab:80#header:server` | `version_disclosure:http://home.example.lab:80#header:server` | http_probe |
| `metrics_unauth:http://metrics.example.lab:3000/metrics` | `metrics_unauth:http://metrics.example.lab:3000/metrics` | cd_backup_config |
| `version_disclosure:http://metrics.example.lab:3000/api/health` | `version_disclosure:http://metrics.example.lab:3000/api/health` | cd_api |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `version_disclosure:https://store.example.lab/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/rest/admin/application-version"} |
| `api_docs:http://metrics.example.lab:3000/public/api-merged.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://metrics.example.lab:3000/public/api-merged.json"} |
| `admin_login:http://s3-console.example.lab:9001/` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://s3-console.example.lab:9001/"} |
| `dir_listing:https://store.example.lab/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/support/logs"} |
| `api_docs:http://metrics.example.lab:3000/public/openapi3.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://metrics.example.lab:3000/public/openapi3.json"} |
| `dir_listing:https://store.example.lab/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/encryptionkeys"} |
