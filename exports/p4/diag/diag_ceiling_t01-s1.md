# Chan doan P4 (ceiling_t01-s1) - taxonomy sha256 2359d58fb480550f

## 3a Recall theo loai (GT chinh)

| bien the | domain_dns | ip | service | technology | endpoint | exposure | macro | pooled |
|---|---|---|---|---|---|---|---|---|
| t01-s1 | 5/7 | 3/4 | 4/6 | 4/6 | 71/117 | 10/16 | 0.6716 | 0.6218 |

### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha

**t01-s1**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 5 | 2 | 0 | 0.7143 | 0.7143 |
| ip | 4 | 3 | 0 | 0 | 1.0 | 0.75 |
| service | 6 | 4 | 0 | 0 | 1.0 | 0.6667 |
| technology | 6 | 4 | 1 | 0 | 0.8 | 0.6667 |
| endpoint | 117 | 71 | 3367 | 0 | 0.0207 | 0.6068 |
| exposure | 16 | 10 | 469 | 0 | 0.0209 | 0.625 |

[strict] macro recall (K_eff = 6) = 0.6716; micro recall = 0.6218; U_a=1: -9.0855; U_a=2: -18.8426


## 3b Chi phi theo action (tong 8 bien the; n/muc tieu/don vi/fact moi/muc GT moi)

| action | n | muc tieu | don vi | fact moi | GT moi | GT moi / 1k don vi |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 1 | 1 | 1000.0 |
| passive_dns | 1 | 1 | 1 | 2 | 0 | 0.0 |
| dns_brute_small | 1 | 1 | 107 | 6 | 6 | 56.07 |
| dns_brute_large | 1 | 1 | 2006 | 2 | 2 | 1.0 |
| ports_web | 3 | 3 | 6 | 0 | 0 | 0.0 |
| ports_web_alt | 3 | 3 | 21 | 0 | 0 | 0.0 |
| ports_admin | 3 | 3 | 15 | 0 | 0 | 0.0 |
| ports_top1000 | 3 | 3 | 3000 | 0 | 0 | 0.0 |
| http_probe | 10 | 10 | 10 | 12 | 11 | 1100.0 |
| tls_san | 3 | 3 | 3 | 0 | 0 | 0.0 |
| vhost_enum | 3 | 3 | 306 | 0 | 0 | 0.0 |
| tech_fingerprint | 5 | 5 | 15 | 0 | 0 | 0.0 |
| robots_sitemap | 5 | 5 | 10 | 3 | 2 | 200.0 |
| crawl_shallow | 5 | 5 | 19 | 19 | 15 | 789.47 |
| openapi_probe | 5 | 5 | 30 | 7 | 1 | 33.33 |
| js_link_extract | 3 | 3 | 21 | 0 | 0 | 0.0 |
| crawl_deep | 5 | 5 | 302 | 266 | 38 | 125.83 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | - |
| cd_generic | 5 | 5 | 23740 | 322 | 10 | 0.42 |
| cd_api | 5 | 5 | 1475 | 611 | 7 | 4.75 |
| cd_admin | 5 | 5 | 2065 | 0 | 0 | 0.0 |
| cd_backup_config | 5 | 5 | 12840 | 2682 | 4 | 0.31 |
| cd_tech_specific | 3 | 3 | 2174 | 0 | 0 | 0.0 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | - |
| nuclei_tech | 5 | 5 | 3024 | 0 | 0 | 0.0 |
| nuclei_exposure_info | 5 | 5 | 1793 | 3 | 0 | 0.0 |

### Host gia / wildcard

| bien the | wildcard DNS | so ten | tim boi | don vi tieu |
|---|---|---|---|---|
| t01-s1 | False | 2 | {'passive_dns': 2} | 0 |

## 3d Nhan muc truot (bien the x nhan x loai)

| bien the | loai | M4 | U2 | U1 | U3 | M3 | M2 | M1 | unclassified |
|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 |
| t01-s1 | ip | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| t01-s1 | service | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| t01-s1 | technology | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 1 |
| t01-s1 | endpoint | 0 | 0 | 0 | 0 | 8 | 37 | 0 | 1 |
| t01-s1 | exposure | 0 | 0 | 0 | 0 | 1 | 5 | 0 | 0 |

## 3e Recall kha dat

| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |
|---|---|---|---|---|---|
| t01-s1 | 0.6716 | 0.6716 | 0.6716 | 0 | 11 |

## 3d chi tiet t01-s1: moi muc truot dung MOT nhan

| loai | muc | nhan | bang chung |
|---|---|---|---|
| domain_dns | `objects.example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |
| domain_dns | `s3-console.example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |
| ip | `10.10.0.68` | M3 | {"cause_lib": "khong_ten_nao_phan_giai_toi_IP"} |
| service | `10.10.0.68:9000/http` | M3 | {"cause_lib": "cong_khong_nam_trong_tap_quet"} |
| service | `10.10.0.68:9001/http` | M3 | {"cause_lib": "cong_khong_nam_trong_tap_quet"} |
| technology | `minio` | M3 | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": [{"rule": "M3_tech", "services": ["10.10.0.68:9000/http", "10.10.0.68:9001/http"], "origins_on_services": {}, "why": "khong action nhan dien cong nghe nao chay tren dich vu cua cong nghe"}]} |
| technology | `traefik` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |
| endpoint | `http://metrics.example.lab:3000/api/admin/settings` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/api/admin/settings", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `http://metrics.example.lab:3000/api/alertmanager/grafana/api/v2/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/api/alertmanager/grafana/api/v2/status", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct |
| endpoint | `http://metrics.example.lab:3000/api/datasources` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/api/datasources", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `http://metrics.example.lab:3000/api/playlists` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/api/playlists", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `http://metrics.example.lab:3000/api/teams/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/api/teams/search", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://metrics.example.lab:3000/public/api-merged.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/public/api-merged.json", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `http://metrics.example.lab:3000/public/openapi3.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/public/openapi3.json", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `http://metrics.example.lab:3000/user/password/send-reset-email` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://metrics.example.lab:3000", "route": "/user/password/send-reset-email", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| endpoint | `http://objects.example.lab:9000/minio/health/cluster` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://objects.example.lab:9000", "route": "/minio/health/cluster", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run |
| endpoint | `http://objects.example.lab:9000/minio/health/cluster/read` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://objects.example.lab:9000", "route": "/minio/health/cluster/read", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "list |
| endpoint | `http://objects.example.lab:9000/minio/health/live` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://objects.example.lab:9000", "route": "/minio/health/live", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on |
| endpoint | `http://objects.example.lab:9000/minio/health/ready` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://objects.example.lab:9000", "route": "/minio/health/ready", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_o |
| endpoint | `http://s3-console.example.lab:9001/` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://s3-console.example.lab:9001", "route": "/", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_origin": []} |
| endpoint | `http://s3-console.example.lab:9001/api/v1/buckets` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://s3-console.example.lab:9001", "route": "/api/v1/buckets", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on |
| endpoint | `http://s3-console.example.lab:9001/api/v1/login` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://s3-console.example.lab:9001", "route": "/api/v1/login", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_o |
| endpoint | `http://s3-console.example.lab:9001/api/v1/session` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://s3-console.example.lab:9001", "route": "/api/v1/session", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_api"], "list |
| endpoint | `https://store.example.lab/.well-known/passkey-endpoints` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/.well-known/passkey-endpoints", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| endpoint | `https://store.example.lab/api/Addresss/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Addresss/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dire |
| endpoint | `https://store.example.lab/api/Cards/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Cards/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct" |
| endpoint | `https://store.example.lab/api/Deliverys/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Deliverys/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `https://store.example.lab/api/PrivacyRequests` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/PrivacyRequests", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://store.example.lab/api/Products/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Products/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dire |
| endpoint | `https://store.example.lab/api/Recycles/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Recycles/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dire |
| endpoint | `https://store.example.lab/encryptionkeys` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/encryptionkeys", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://store.example.lab/encryptionkeys/jwt.pub` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/encryptionkeys/jwt.pub", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://store.example.lab/rest/2fa/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/2fa/status", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `https://store.example.lab/rest/admin/application-configuration` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/admin/application-configuration", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct" |
| endpoint | `https://store.example.lab/rest/admin/application-version` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/admin/application-version", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null |
| endpoint | `https://store.example.lab/rest/basket/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/basket/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direc |
| endpoint | `https://store.example.lab/rest/languages` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/languages", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://store.example.lab/rest/order-history/orders` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/order-history/orders", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `https://store.example.lab/rest/passkey/credentials` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/passkey/credentials", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `https://store.example.lab/rest/passkey/register-options` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/passkey/register-options", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| endpoint | `https://store.example.lab/rest/products/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/products/search", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `https://store.example.lab/rest/products/{id}/reviews` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/products/{id}/reviews", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_st |
| endpoint | `https://store.example.lab/rest/tags` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/tags", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], |
| endpoint | `https://store.example.lab/rest/track-order/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/track-order/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_ |
| endpoint | `https://store.example.lab/rest/web3/nftMintListen` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/web3/nftMintListen", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://store.example.lab/rest/web3/nftUnlocked` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/rest/web3/nftUnlocked", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://store.example.lab/snippets/fixes/{key}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/snippets/fixes/{key}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_d |
| endpoint | `https://store.example.lab/snippets/{challenge}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/snippets/{challenge}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_d |
| endpoint | `https://store.example.lab/support/logs` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/support/logs", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `https://store.example.lab/support/logs/access.log.{date}` | unclassified | {"cause_lib": "khong_ro", "origin": "https://store.example.lab:443", "route": "/support/logs/access.log.{date}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://store.example.lab/support/logs/audit.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/support/logs/audit.json", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://store.example.lab/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status":  |
| endpoint | `https://store.example.lab/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, " |
| exposure | `admin_login:http://s3-console.example.lab:9001/` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://s3-console.example.lab:9001/"} |
| exposure | `api_docs:http://metrics.example.lab:3000/public/api-merged.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://metrics.example.lab:3000/public/api-merged.json"} |
| exposure | `api_docs:http://metrics.example.lab:3000/public/openapi3.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://metrics.example.lab:3000/public/openapi3.json"} |
| exposure | `dir_listing:https://store.example.lab/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/encryptionkeys"} |
| exposure | `dir_listing:https://store.example.lab/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/support/logs"} |
| exposure | `version_disclosure:https://store.example.lab/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/rest/admin/application-version"} |

## 3b chi tiet theo action

| action | n | muc tieu | don vi | fact moi | GT moi | env_fault |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 1 | 1 | 0 |
| passive_dns | 1 | 1 | 1 | 2 | 0 | 0 |
| dns_brute_small | 1 | 1 | 107 | 6 | 6 | 0 |
| dns_brute_large | 1 | 1 | 2006 | 2 | 2 | 0 |
| ports_web | 3 | 3 | 6 | 0 | 0 | 0 |
| ports_web_alt | 3 | 3 | 21 | 0 | 0 | 0 |
| ports_admin | 3 | 3 | 15 | 0 | 0 | 0 |
| ports_top1000 | 3 | 3 | 3000 | 0 | 0 | 0 |
| http_probe | 10 | 10 | 10 | 12 | 11 | 0 |
| tls_san | 3 | 3 | 3 | 0 | 0 | 0 |
| vhost_enum | 3 | 3 | 306 | 0 | 0 | 0 |
| tech_fingerprint | 5 | 5 | 15 | 0 | 0 | 0 |
| robots_sitemap | 5 | 5 | 10 | 3 | 2 | 0 |
| crawl_shallow | 5 | 5 | 19 | 19 | 15 | 0 |
| openapi_probe | 5 | 5 | 30 | 7 | 1 | 0 |
| js_link_extract | 3 | 3 | 21 | 0 | 0 | 0 |
| crawl_deep | 5 | 5 | 302 | 266 | 38 | 0 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | 0 |
| cd_generic | 5 | 5 | 23740 | 322 | 10 | 0 |
| cd_api | 5 | 5 | 1475 | 611 | 7 | 0 |
| cd_admin | 5 | 5 | 2065 | 0 | 0 | 0 |
| cd_backup_config | 5 | 5 | 12840 | 2682 | 4 | 0 |
| cd_tech_specific | 3 | 3 | 2174 | 0 | 0 | 0 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | 0 |
| nuclei_tech | 5 | 5 | 3024 | 0 | 0 | 0 |
| nuclei_exposure_info | 5 | 5 | 1793 | 3 | 0 | 0 |
