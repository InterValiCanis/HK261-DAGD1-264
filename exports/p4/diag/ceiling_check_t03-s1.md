# Kiem tra cong thuc tran doc lap - t03-s1

ok = True

- [x] domain_dns: doc lap 6/7 == lib 6/7
- [x] domain_dns: tong = tim thay + truot (7 = 6 + 1)
- [x] domain_dns: truot = tong nhan (1 = 1), khong muc thieu nhan
- [x] domain_dns: moi muc nhan trong diag deu la muc truot that
- [x] ip: doc lap 3/3 == lib 3/3
- [x] ip: tong = tim thay + truot (3 = 3 + 0)
- [x] ip: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] ip: moi muc nhan trong diag deu la muc truot that
- [x] service: doc lap 6/6 == lib 6/6
- [x] service: tong = tim thay + truot (6 = 6 + 0)
- [x] service: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] service: moi muc nhan trong diag deu la muc truot that
- [x] technology: doc lap 5/5 == lib 5/5
- [x] technology: tong = tim thay + truot (5 = 5 + 0)
- [x] technology: truot = tong nhan (0 = 0), khong muc thieu nhan
- [x] technology: moi muc nhan trong diag deu la muc truot that
- [x] endpoint: doc lap 80/153 == lib 80/153
- [x] endpoint: tong = tim thay + truot (153 = 80 + 73)
- [x] endpoint: truot = tong nhan (73 = 73), khong muc thieu nhan
- [x] endpoint: moi muc nhan trong diag deu la muc truot that
- [x] exposure: doc lap 7/19 == lib 7/19
- [x] exposure: tong = tim thay + truot (19 = 7 + 12)
- [x] exposure: truot = tong nhan (12 = 12), khong muc thieu nhan
- [x] exposure: moi muc nhan trong diag deu la muc truot that
- [x] macro doc lap (K_eff=6) 0.7914 ~ lib 0.7914 (|d| <= 1e-4)
- [x] domain_dns: FP doc lap 2 == harness tinh lai 2; precision 0.75 == 0.75
- [x] ip: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] service: FP doc lap 0 == harness tinh lai 0; precision 1.0 == 1.0
- [x] technology: FP doc lap 1 == harness tinh lai 1; precision 0.8333 == 0.8333
- [x] endpoint: FP doc lap 793 == harness tinh lai 793; precision 0.0916 == 0.0916
- [x] exposure: FP doc lap 58 == harness tinh lai 58; precision 0.1077 == 0.1077
- [x] K_eff 6 == harness tinh lai 6; micro 0.5544 == 0.5544
- [x] U_alpha doc lap {'1': -0.6622, '2': -2.1157} == harness tinh lai {'1': -0.6622, '2': -2.1157}
- [x] FP loai GT rong {} == harness tinh lai {}
- [x] trung tinh (waf_protected) doc lap [0, 0, 0, 0, 0, 0] == harness tinh lai [0, 0, 0, 0, 0, 0]
- [x] [relaxed] doc lap TP/FP/trung tinh == harness (70 fact relaxed_exists)
- [x] [relaxed] macro 0.7932 / micro 0.5616 / U {'1': -0.6718, '2': -2.1367} == harness 0.7932 / 0.5616 / {'1': -0.6718, '2': -2.1367}
- [x] [strict] relaxed_exists trung tinh: so lieu khong doi khi them fact relaxed
- [x] (i) doc lap 0.8022 ~ diag 0.8022 (|d| <= 1e-4)
- [x] (ii) doc lap 0.8022 ~ diag 0.8022 (|d| <= 1e-4)

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0.75 | 0.8571 |
| ip | 3 | 3 | 0 | 1.0 | 1.0 |
| service | 6 | 6 | 0 | 1.0 | 1.0 |
| technology | 5 | 5 | 1 | 0.8333 | 1.0 |
| endpoint | 153 | 80 | 793 | 0.0916 | 0.5229 |
| exposure | 19 | 7 | 58 | 0.1077 | 0.3684 |

macro (K_eff=6) = 0.7914; micro = 0.5544; U_alpha = {'1': -0.6622, '2': -2.1157}; FP tren loai GT rong = {}

## domain_dns

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `files.example.lab` | `files.example.lab` | dns_brute_large |
| `grafana.example.lab` | `grafana.example.lab` | passive_dns |
| `ns.example.lab` | `ns.example.lab` | dns_brute_small |
| `tsdb.example.lab` | `tsdb.example.lab` | ct_log_query |
| `console.example.lab` | `console.example.lab` | dns_brute_large |
| `store.example.lab` | `store.example.lab` | ct_log_query |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |

## ip

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.53` | `10.10.0.53` | dns_brute_small |
| `10.10.0.58` | `10.10.0.58` | dns_brute_small |
| `10.10.0.214` | `10.10.0.214` | dns_brute_large |

| truot (GT) | nhan | bang chung |
|---|---|---|

## service

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `10.10.0.58:443/https` | `10.10.0.58:443/https` | http_probe |
| `10.10.0.214:9001/http` | `10.10.0.214:9001/http` | http_probe |
| `10.10.0.58:8080/http` | `10.10.0.58:8080/http` | http_probe |
| `10.10.0.53:53/dns` | `10.10.0.53:53/dns` | dns_brute_small |
| `10.10.0.58:80/http` | `10.10.0.58:80/http` | http_probe |
| `10.10.0.214:9000/http` | `10.10.0.214:9000/http` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|

## technology

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `prometheus` | `prometheus` | crawl_shallow |
| `juice-shop` | `juice-shop` | http_probe |
| `minio` | `minio` | http_probe |
| `grafana` | `grafana` | crawl_shallow |
| `caddy` | `caddy` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|

## endpoint

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `http://grafana.example.lab:8080/api/orgs` | `http://grafana.example.lab:8080/api/orgs` | crawl_deep |
| `https://store.example.lab/api/Users` | `https://store.example.lab/api/Users` | crawl_deep |
| `https://store.example.lab/api/SecurityQuestions` | `https://store.example.lab/api/SecurityQuestions` | crawl_deep |
| `https://store.example.lab/promotion` | `https://store.example.lab/promotion` | cd_generic |
| `https://store.example.lab/rest/image-captcha` | `https://store.example.lab/rest/image-captcha` | crawl_deep |
| `https://store.example.lab/ftp/quarantine` | `https://store.example.lab/ftp/quarantine` | crawl_shallow |
| `https://store.example.lab/api-docs` | `https://store.example.lab/api-docs` | openapi_probe |
| `http://grafana.example.lab:8080/login` | `http://grafana.example.lab:8080/login` | crawl_shallow |
| `https://store.example.lab/api/Complaints` | `https://store.example.lab/api/Complaints` | crawl_deep |
| `http://console.example.lab:9001/` | `http://console.example.lab:9001/` | http_probe |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `https://store.example.lab/rest/web3/nftMintListen` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/web3/nftMintListen", "app": "juice-sh |
| `https://tsdb.example.lab/api/v1/notifications` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/notifications", "app": "prometheus", |
| `http://files.example.lab:9000/minio/health/cluster/read` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://files.example.lab:9000", "route": "/minio/health/cluster/read", "app": "minio", "u1_check": { |
| `https://tsdb.example.lab/-/ready` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/-/ready", "app": "prometheus", "u1_check":  |
| `https://tsdb.example.lab/debug/pprof` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://tsdb.example.lab:443", "route": "/debug/pprof", "app": "prometheus", "u1_check": {"oracle_label":  |
| `https://store.example.lab/support/logs/access.log.{date}` | unclassified | {"cause_lib": "khong_ro", "origin": "https://store.example.lab:443", "route": "/support/logs/access.log.{date}", "app": "juice-shop", "u1_check": {"oracle_label |
| `https://tsdb.example.lab/api/v1/openapi.yaml` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/openapi.yaml", "app": "prometheus",  |
| `https://tsdb.example.lab/api/v1/targets/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/targets/metadata", "app": "prometheu |
| `https://store.example.lab/encryptionkeys/premium.key` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/encryptionkeys/premium.key", "app": "juice |
| `https://store.example.lab/api/Recycles/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Recycles/{id}", "app": "juice-shop", " |

## exposure

| tim thay (GT) | fact attacker | action |
|---|---|---|
| `metrics_unauth:http://grafana.example.lab:8080/metrics` | `metrics_unauth:http://grafana.example.lab:8080/metrics` | cd_tech_specific |
| `api_docs:https://store.example.lab/api-docs` | `api_docs:https://store.example.lab/api-docs` | crawl_deep |
| `dir_listing:https://store.example.lab/ftp` | `dir_listing:https://store.example.lab/ftp` | crawl_shallow |
| `api_docs:http://grafana.example.lab:8080/swagger` | `api_docs:http://grafana.example.lab:8080/swagger` | cd_api |
| `dir_listing:https://store.example.lab/ftp/quarantine` | `dir_listing:https://store.example.lab/ftp/quarantine` | crawl_shallow |
| `admin_login:http://grafana.example.lab:8080/login` | `admin_login:http://grafana.example.lab:8080/login` | crawl_shallow |
| `version_disclosure:http://grafana.example.lab:8080/api/health` | `version_disclosure:http://grafana.example.lab:8080/api/health` | cd_api |

| truot (GT) | nhan | bang chung |
|---|---|---|
| `backup_config:https://tsdb.example.lab/api/v1/status/config` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://tsdb.example.lab/api/v1/status/config"} |
| `metrics_unauth:https://store.example.lab/metrics` | U2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/metrics"} |
| `api_docs:https://tsdb.example.lab/api/v1/openapi.yaml` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://tsdb.example.lab/api/v1/openapi.yaml"} |
| `version_disclosure:https://store.example.lab/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/rest/admin/application-version"} |
| `api_docs:http://grafana.example.lab:8080/public/api-merged.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://grafana.example.lab:8080/public/api-merged.json"} |
| `dir_listing:https://store.example.lab/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/support/logs"} |
| `version_disclosure:https://tsdb.example.lab/api/v1/status/buildinfo` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://tsdb.example.lab/api/v1/status/buildinfo"} |
| `dir_listing:https://store.example.lab/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/encryptionkeys"} |
| `admin_login:https://tsdb.example.lab/query` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| `admin_login:http://console.example.lab:9001/` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
