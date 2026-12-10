# Chan doan P4 (ceiling_t03-s1) - taxonomy sha256 2359d58fb480550f

## 3a Recall theo loai (GT chinh)

| bien the | domain_dns | ip | service | technology | endpoint | exposure | macro | pooled |
|---|---|---|---|---|---|---|---|---|
| t03-s1 | 6/7 | 3/3 | 6/6 | 5/5 | 80/153 | 7/19 | 0.7914 | 0.5544 |

### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha

**t03-s1**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| ip | 3 | 3 | 0 | 0 | 1.0 | 1.0 |
| service | 6 | 6 | 0 | 0 | 1.0 | 1.0 |
| technology | 5 | 5 | 1 | 0 | 0.8333 | 1.0 |
| endpoint | 153 | 80 | 793 | 0 | 0.0916 | 0.5229 |
| exposure | 19 | 7 | 58 | 0 | 0.1077 | 0.3684 |

[strict] macro recall (K_eff = 6) = 0.7914; micro recall = 0.5544; U_a=1: -0.6622; U_a=2: -2.1157


## 3b Chi phi theo action (tong 8 bien the; n/muc tieu/don vi/fact moi/muc GT moi)

| action | n | muc tieu | don vi | fact moi | GT moi | GT moi / 1k don vi |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 2 | 2 | 2000.0 |
| passive_dns | 1 | 1 | 1 | 3 | 1 | 1000.0 |
| dns_brute_small | 1 | 1 | 109 | 4 | 4 | 36.7 |
| dns_brute_large | 1 | 1 | 2006 | 3 | 3 | 1.5 |
| ports_web | 3 | 3 | 6 | 0 | 0 | 0.0 |
| ports_web_alt | 3 | 3 | 21 | 0 | 0 | 0.0 |
| ports_admin | 3 | 3 | 15 | 0 | 0 | 0.0 |
| ports_top1000 | 3 | 3 | 3000 | 0 | 0 | 0.0 |
| http_probe | 18 | 18 | 11 | 17 | 12 | 1090.91 |
| tls_san | 3 | 3 | 3 | 0 | 0 | 0.0 |
| vhost_enum | 5 | 5 | 205 | 0 | 0 | 0.0 |
| tech_fingerprint | 9 | 9 | 18 | 1 | 0 | 0.0 |
| robots_sitemap | 9 | 9 | 12 | 5 | 2 | 166.67 |
| crawl_shallow | 9 | 9 | 23 | 27 | 19 | 826.09 |
| openapi_probe | 9 | 9 | 36 | 4 | 1 | 27.78 |
| js_link_extract | 6 | 6 | 18 | 0 | 0 | 0.0 |
| crawl_deep | 9 | 9 | 482 | 162 | 47 | 97.51 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | - |
| cd_generic | 9 | 9 | 28488 | 102 | 5 | 0.18 |
| cd_api | 9 | 9 | 1770 | 304 | 8 | 4.52 |
| cd_admin | 9 | 9 | 2478 | 0 | 0 | 0.0 |
| cd_backup_config | 9 | 9 | 15408 | 188 | 0 | 0.0 |
| cd_tech_specific | 9 | 9 | 1204 | 139 | 3 | 2.49 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | - |
| nuclei_tech | 9 | 9 | 3626 | 0 | 0 | 0.0 |
| nuclei_exposure_info | 9 | 9 | 2196 | 0 | 0 | 0.0 |

### Host gia / wildcard

| bien the | wildcard DNS | so ten | tim boi | don vi tieu |
|---|---|---|---|---|
| t03-s1 | False | 2 | {'passive_dns': 2} | 0 |

## 3d Nhan muc truot (bien the x nhan x loai)

| bien the | loai | M4 | U2 | U1 | U3 | M3 | M2 | M1 | unclassified |
|---|---|---|---|---|---|---|---|---|---|
| t03-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t03-s1 | endpoint | 0 | 6 | 0 | 0 | 4 | 38 | 24 | 1 |
| t03-s1 | exposure | 0 | 2 | 0 | 0 | 0 | 5 | 3 | 2 |

## 3e Recall kha dat

| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |
|---|---|---|---|---|---|
| t03-s1 | 0.7914 | 0.8022 | 0.8022 | 0 | 11 |

## 3d chi tiet t03-s1: moi muc truot dung MOT nhan

| loai | muc | nhan | bang chung |
|---|---|---|---|
| domain_dns | `example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |
| endpoint | `http://console.example.lab:9001/api/v1/buckets` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://console.example.lab:9001", "route": "/api/v1/buckets", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [ |
| endpoint | `http://console.example.lab:9001/api/v1/login` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://console.example.lab:9001", "route": "/api/v1/login", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], |
| endpoint | `http://files.example.lab:9000/minio/health/cluster` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://files.example.lab:9000", "route": "/minio/health/cluster", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_r |
| endpoint | `http://files.example.lab:9000/minio/health/cluster/read` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://files.example.lab:9000", "route": "/minio/health/cluster/read", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "li |
| endpoint | `http://files.example.lab:9000/minio/health/live` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://files.example.lab:9000", "route": "/minio/health/live", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_ |
| endpoint | `http://files.example.lab:9000/minio/health/ready` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://files.example.lab:9000", "route": "/minio/health/ready", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run |
| endpoint | `http://grafana.example.lab:8080/api/admin/settings` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://grafana.example.lab:8080", "route": "/api/admin/settings", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `http://grafana.example.lab:8080/api/alertmanager/grafana/api/v2/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://grafana.example.lab:8080", "route": "/api/alertmanager/grafana/api/v2/status", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct |
| endpoint | `http://grafana.example.lab:8080/api/datasources` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://grafana.example.lab:8080", "route": "/api/datasources", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `http://grafana.example.lab:8080/api/playlists` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://grafana.example.lab:8080", "route": "/api/playlists", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `http://grafana.example.lab:8080/api/teams/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://grafana.example.lab:8080", "route": "/api/teams/search", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://grafana.example.lab:8080/apis` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "http://grafana.example.lab:8080", "route": "/apis", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": {"429": 1}, "in_wordlists": ["cd_generic"], "l |
| endpoint | `http://grafana.example.lab:8080/public/api-merged.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://grafana.example.lab:8080", "route": "/public/api-merged.json", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `http://grafana.example.lab:8080/public/openapi3.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://grafana.example.lab:8080", "route": "/public/openapi3.json", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `http://grafana.example.lab:8080/signup` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "http://grafana.example.lab:8080", "route": "/signup", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": {"429": 1}, "in_wordlists": ["cd_generic"],  |
| endpoint | `http://grafana.example.lab:8080/user/password/send-reset-email` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://grafana.example.lab:8080", "route": "/user/password/send-reset-email", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| endpoint | `https://store.example.lab/.well-known/passkey-endpoints` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/.well-known/passkey-endpoints", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| endpoint | `https://store.example.lab/api/Addresss/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Addresss/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dire |
| endpoint | `https://store.example.lab/api/Cards/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Cards/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct" |
| endpoint | `https://store.example.lab/api/Deliverys/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Deliverys/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `https://store.example.lab/api/PrivacyRequests` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/PrivacyRequests", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://store.example.lab/api/Products/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Products/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dire |
| endpoint | `https://store.example.lab/api/Recycles/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/api/Recycles/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dire |
| endpoint | `https://store.example.lab/encryptionkeys` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/encryptionkeys", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://store.example.lab/encryptionkeys/jwt.pub` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/encryptionkeys/jwt.pub", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://store.example.lab/encryptionkeys/premium.key` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/encryptionkeys/premium.key", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `https://store.example.lab/metrics` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://store.example.lab:443", "route": "/metrics", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 4}, "attacker_status_direct": null, "in_wordlists": ["cd_backup_config", |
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
| endpoint | `https://store.example.lab/security.txt` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://store.example.lab:443", "route": "/security.txt", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], |
| endpoint | `https://store.example.lab/snippets/fixes/{key}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/snippets/fixes/{key}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_d |
| endpoint | `https://store.example.lab/snippets/{challenge}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/snippets/{challenge}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_d |
| endpoint | `https://store.example.lab/support/logs` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/support/logs", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `https://store.example.lab/support/logs/access.log.{date}` | unclassified | {"cause_lib": "khong_ro", "origin": "https://store.example.lab:443", "route": "/support/logs/access.log.{date}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://store.example.lab/support/logs/audit.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/support/logs/audit.json", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://store.example.lab/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status":  |
| endpoint | `https://store.example.lab/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://store.example.lab:443", "route": "/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, " |
| endpoint | `https://tsdb.example.lab/-/healthy` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/-/healthy", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [],  |
| endpoint | `https://tsdb.example.lab/-/quit` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/-/quit", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 405, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "li |
| endpoint | `https://tsdb.example.lab/-/ready` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/-/ready", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "l |
| endpoint | `https://tsdb.example.lab/-/reload` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/-/reload", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 405, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], " |
| endpoint | `https://tsdb.example.lab/api/v1/alertmanagers` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/alertmanagers", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://tsdb.example.lab/api/v1/alerts` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/alerts", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `https://tsdb.example.lab/api/v1/label/__name__/values` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/label/__name__/values", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, " |
| endpoint | `https://tsdb.example.lab/api/v1/labels` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/labels", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `https://tsdb.example.lab/api/v1/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/metadata", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://tsdb.example.lab/api/v1/notifications` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/notifications", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://tsdb.example.lab/api/v1/openapi.yaml` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/openapi.yaml", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `https://tsdb.example.lab/api/v1/rules` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/rules", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [ |
| endpoint | `https://tsdb.example.lab/api/v1/scrape_pools` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/scrape_pools", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `https://tsdb.example.lab/api/v1/status/buildinfo` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/status/buildinfo", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://tsdb.example.lab/api/v1/status/config` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/status/config", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://tsdb.example.lab/api/v1/status/flags` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/status/flags", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `https://tsdb.example.lab/api/v1/status/runtimeinfo` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/status/runtimeinfo", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `https://tsdb.example.lab/api/v1/status/tsdb` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/status/tsdb", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `https://tsdb.example.lab/api/v1/status/walreplay` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/status/walreplay", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://tsdb.example.lab/api/v1/targets` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/targets", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": |
| endpoint | `https://tsdb.example.lab/api/v1/targets/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/api/v1/targets/metadata", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://tsdb.example.lab/debug/pprof` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://tsdb.example.lab:443", "route": "/debug/pprof", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": ["tech_go"], "lis |
| endpoint | `https://tsdb.example.lab/federate` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://tsdb.example.lab:443", "route": "/federate", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], " |
| endpoint | `https://tsdb.example.lab/metrics` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://tsdb.example.lab:443", "route": "/metrics", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 5}, "attacker_status_direct": null, "in_wordlists": ["cd_backup_config",  |
| exposure | `admin_login:http://console.example.lab:9001/` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `admin_login:https://tsdb.example.lab/query` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `api_docs:http://grafana.example.lab:8080/public/api-merged.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://grafana.example.lab:8080/public/api-merged.json"} |
| exposure | `api_docs:http://grafana.example.lab:8080/public/openapi3.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://grafana.example.lab:8080/public/openapi3.json"} |
| exposure | `api_docs:https://tsdb.example.lab/api/v1/openapi.yaml` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://tsdb.example.lab/api/v1/openapi.yaml"} |
| exposure | `backup_config:https://tsdb.example.lab/api/v1/status/config` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://tsdb.example.lab/api/v1/status/config"} |
| exposure | `dir_listing:https://store.example.lab/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/encryptionkeys"} |
| exposure | `dir_listing:https://store.example.lab/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/support/logs"} |
| exposure | `metrics_unauth:https://store.example.lab/metrics` | U2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/metrics"} |
| exposure | `metrics_unauth:https://tsdb.example.lab/metrics` | U2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://tsdb.example.lab/metrics"} |
| exposure | `version_disclosure:https://store.example.lab/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://store.example.lab/rest/admin/application-version"} |
| exposure | `version_disclosure:https://tsdb.example.lab/api/v1/status/buildinfo` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://tsdb.example.lab/api/v1/status/buildinfo"} |

## 3b chi tiet theo action

| action | n | muc tieu | don vi | fact moi | GT moi | env_fault |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 2 | 2 | 0 |
| passive_dns | 1 | 1 | 1 | 3 | 1 | 0 |
| dns_brute_small | 1 | 1 | 109 | 4 | 4 | 0 |
| dns_brute_large | 1 | 1 | 2006 | 3 | 3 | 0 |
| ports_web | 3 | 3 | 6 | 0 | 0 | 0 |
| ports_web_alt | 3 | 3 | 21 | 0 | 0 | 0 |
| ports_admin | 3 | 3 | 15 | 0 | 0 | 0 |
| ports_top1000 | 3 | 3 | 3000 | 0 | 0 | 0 |
| http_probe | 18 | 18 | 11 | 17 | 12 | 0 |
| tls_san | 3 | 3 | 3 | 0 | 0 | 0 |
| vhost_enum | 5 | 5 | 205 | 0 | 0 | 1 |
| tech_fingerprint | 9 | 9 | 18 | 1 | 0 | 0 |
| robots_sitemap | 9 | 9 | 12 | 5 | 2 | 0 |
| crawl_shallow | 9 | 9 | 23 | 27 | 19 | 0 |
| openapi_probe | 9 | 9 | 36 | 4 | 1 | 0 |
| js_link_extract | 6 | 6 | 18 | 0 | 0 | 0 |
| crawl_deep | 9 | 9 | 482 | 162 | 47 | 0 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | 0 |
| cd_generic | 9 | 9 | 28488 | 102 | 5 | 0 |
| cd_api | 9 | 9 | 1770 | 304 | 8 | 0 |
| cd_admin | 9 | 9 | 2478 | 0 | 0 | 0 |
| cd_backup_config | 9 | 9 | 15408 | 188 | 0 | 0 |
| cd_tech_specific | 9 | 9 | 1204 | 139 | 3 | 0 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | 0 |
| nuclei_tech | 9 | 9 | 3626 | 0 | 0 | 0 |
| nuclei_exposure_info | 9 | 9 | 2196 | 0 | 0 | 0 |
