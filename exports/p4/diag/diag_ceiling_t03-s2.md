# Chan doan P4 (ceiling_t03-s2) - taxonomy sha256 2359d58fb480550f

## 3a Recall theo loai (GT chinh)

| bien the | domain_dns | ip | service | technology | endpoint | exposure | macro | pooled |
|---|---|---|---|---|---|---|---|---|
| t03-s2 | 6/7 | 4/4 | 5/5 | 4/5 | 66/154 | 6/19 | 0.7336 | 0.4691 |

### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha

**t03-s2**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| ip | 4 | 4 | 0 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 0 | 1.0 | 1.0 |
| technology | 5 | 4 | 1 | 0 | 0.8 | 0.8 |
| endpoint | 154 | 66 | 115 | 0 | 0.3646 | 0.4286 |
| exposure | 19 | 6 | 27 | 0 | 0.1818 | 0.3158 |

[strict] macro recall (K_eff = 6) = 0.7336; micro recall = 0.4691; U_a=1: 0.2913; U_a=2: -0.1509


## 3b Chi phi theo action (tong 8 bien the; n/muc tieu/don vi/fact moi/muc GT moi)

| action | n | muc tieu | don vi | fact moi | GT moi | GT moi / 1k don vi |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 1 | 1 | 1000.0 |
| passive_dns | 1 | 1 | 1 | 6 | 4 | 4000.0 |
| dns_brute_small | 1 | 1 | 111 | 6 | 6 | 54.05 |
| dns_brute_large | 1 | 1 | 2006 | 0 | 0 | 0.0 |
| ports_web | 4 | 4 | 8 | 0 | 0 | 0.0 |
| ports_web_alt | 4 | 4 | 28 | 0 | 0 | 0.0 |
| ports_admin | 4 | 4 | 20 | 0 | 0 | 0.0 |
| ports_top1000 | 4 | 4 | 4000 | 0 | 0 | 0.0 |
| http_probe | 12 | 12 | 7 | 13 | 11 | 1571.43 |
| tls_san | 3 | 3 | 3 | 0 | 0 | 0.0 |
| vhost_enum | 4 | 4 | 204 | 0 | 0 | 0.0 |
| tech_fingerprint | 6 | 6 | 18 | 1 | 0 | 0.0 |
| robots_sitemap | 6 | 6 | 12 | 4 | 2 | 166.67 |
| crawl_shallow | 6 | 6 | 33 | 42 | 16 | 484.85 |
| openapi_probe | 6 | 6 | 36 | 2 | 1 | 27.78 |
| js_link_extract | 6 | 6 | 24 | 0 | 0 | 0.0 |
| crawl_deep | 6 | 6 | 434 | 87 | 38 | 87.56 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | - |
| cd_generic | 6 | 6 | 28488 | 28 | 5 | 0.18 |
| cd_api | 6 | 6 | 1770 | 20 | 2 | 1.13 |
| cd_admin | 6 | 6 | 2478 | 2 | 0 | 0.0 |
| cd_backup_config | 6 | 6 | 15408 | 11 | 4 | 0.26 |
| cd_tech_specific | 6 | 6 | 1172 | 8 | 1 | 0.85 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | - |
| nuclei_tech | 6 | 6 | 3628 | 0 | 0 | 0.0 |
| nuclei_exposure_info | 6 | 6 | 2132 | 5 | 0 | 0.0 |

### Host gia / wildcard

| bien the | wildcard DNS | so ten | tim boi | don vi tieu |
|---|---|---|---|---|
| t03-s2 | False | 2 | {'passive_dns': 2} | 0 |

## 3d Nhan muc truot (bien the x nhan x loai)

| bien the | loai | M4 | U2 | U1 | U3 | M3 | M2 | M1 | unclassified |
|---|---|---|---|---|---|---|---|---|---|
| t03-s2 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t03-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t03-s2 | endpoint | 0 | 19 | 0 | 0 | 4 | 40 | 24 | 1 |
| t03-s2 | exposure | 0 | 3 | 0 | 0 | 0 | 5 | 3 | 2 |

## 3e Recall kha dat

| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |
|---|---|---|---|---|---|
| t03-s2 | 0.7336 | 0.7535 | 0.7535 | 0 | 11 |

## 3d chi tiet t03-s2: moi muc truot dung MOT nhan

| loai | muc | nhan | bang chung |
|---|---|---|---|
| domain_dns | `example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |
| technology | `caddy` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |
| endpoint | `http://objects-admin.example.lab/api/v1/buckets` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://objects-admin.example.lab:80", "route": "/api/v1/buckets", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://objects-admin.example.lab/api/v1/login` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://objects-admin.example.lab:80", "route": "/api/v1/login", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": |
| endpoint | `http://objects-admin.example.lab/api/v1/session` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "http://objects-admin.example.lab:80", "route": "/api/v1/session", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": {"429": 1}, "in_wordlists": ["cd_a |
| endpoint | `http://shop.example.lab:3000/.well-known/passkey-endpoints` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/.well-known/passkey-endpoints", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null,  |
| endpoint | `http://shop.example.lab:3000/api/Addresss/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/api/Addresss/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direc |
| endpoint | `http://shop.example.lab:3000/api/Cards/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/api/Cards/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct": |
| endpoint | `http://shop.example.lab:3000/api/Deliverys/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/api/Deliverys/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dire |
| endpoint | `http://shop.example.lab:3000/api/PrivacyRequests` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/api/PrivacyRequests", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `http://shop.example.lab:3000/api/Products/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/api/Products/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direc |
| endpoint | `http://shop.example.lab:3000/api/Recycles/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/api/Recycles/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direc |
| endpoint | `http://shop.example.lab:3000/encryptionkeys` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/encryptionkeys", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": |
| endpoint | `http://shop.example.lab:3000/encryptionkeys/jwt.pub` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/encryptionkeys/jwt.pub", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `http://shop.example.lab:3000/encryptionkeys/premium.key` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/encryptionkeys/premium.key", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `http://shop.example.lab:3000/rest/2fa/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/2fa/status", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `http://shop.example.lab:3000/rest/admin/application-configuration` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/admin/application-configuration", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": |
| endpoint | `http://shop.example.lab:3000/rest/admin/application-version` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/admin/application-version", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| endpoint | `http://shop.example.lab:3000/rest/basket/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/basket/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct |
| endpoint | `http://shop.example.lab:3000/rest/languages` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/languages", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": |
| endpoint | `http://shop.example.lab:3000/rest/order-history/orders` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/order-history/orders", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `http://shop.example.lab:3000/rest/passkey/credentials` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/passkey/credentials", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `http://shop.example.lab:3000/rest/passkey/register-options` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/passkey/register-options", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null,  |
| endpoint | `http://shop.example.lab:3000/rest/products/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/products/search", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `http://shop.example.lab:3000/rest/products/{id}/reviews` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/products/{id}/reviews", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_sta |
| endpoint | `http://shop.example.lab:3000/rest/tags` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/tags", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [],  |
| endpoint | `http://shop.example.lab:3000/rest/track-order/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/track-order/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_d |
| endpoint | `http://shop.example.lab:3000/rest/web3/nftMintListen` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/web3/nftMintListen", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `http://shop.example.lab:3000/rest/web3/nftUnlocked` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/rest/web3/nftUnlocked", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `http://shop.example.lab:3000/snippets/fixes/{key}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/snippets/fixes/{key}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_di |
| endpoint | `http://shop.example.lab:3000/snippets/{challenge}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/snippets/{challenge}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_di |
| endpoint | `http://shop.example.lab:3000/support/logs` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/support/logs", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [ |
| endpoint | `http://shop.example.lab:3000/support/logs/access.log.{date}` | unclassified | {"cause_lib": "khong_ro", "origin": "http://shop.example.lab:3000", "route": "/support/logs/access.log.{date}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": |
| endpoint | `http://shop.example.lab:3000/support/logs/audit.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/support/logs/audit.json", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `http://shop.example.lab:3000/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": n |
| endpoint | `http://shop.example.lab:3000/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://shop.example.lab:3000", "route": "/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "f |
| endpoint | `http://storage.example.lab/minio/health/cluster` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://storage.example.lab:80", "route": "/minio/health/cluster", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_r |
| endpoint | `http://storage.example.lab/minio/health/cluster/read` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://storage.example.lab:80", "route": "/minio/health/cluster/read", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "li |
| endpoint | `http://storage.example.lab/minio/health/live` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://storage.example.lab:80", "route": "/minio/health/live", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_ |
| endpoint | `http://storage.example.lab/minio/health/ready` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://storage.example.lab:80", "route": "/minio/health/ready", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run |
| endpoint | `http://tsdb.example.lab:9090/-/healthy` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/-/healthy", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [],  |
| endpoint | `http://tsdb.example.lab:9090/-/quit` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/-/quit", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 405, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "li |
| endpoint | `http://tsdb.example.lab:9090/-/ready` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/-/ready", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "l |
| endpoint | `http://tsdb.example.lab:9090/-/reload` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/-/reload", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 405, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], " |
| endpoint | `http://tsdb.example.lab:9090/api/v1/alertmanagers` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/alertmanagers", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `http://tsdb.example.lab:9090/api/v1/alerts` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/alerts", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `http://tsdb.example.lab:9090/api/v1/label/__name__/values` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/label/__name__/values", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, " |
| endpoint | `http://tsdb.example.lab:9090/api/v1/labels` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/labels", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `http://tsdb.example.lab:9090/api/v1/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/metadata", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `http://tsdb.example.lab:9090/api/v1/notifications` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/notifications", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `http://tsdb.example.lab:9090/api/v1/openapi.yaml` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/openapi.yaml", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `http://tsdb.example.lab:9090/api/v1/rules` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/rules", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [ |
| endpoint | `http://tsdb.example.lab:9090/api/v1/scrape_pools` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/scrape_pools", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `http://tsdb.example.lab:9090/api/v1/status/buildinfo` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/status/buildinfo", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `http://tsdb.example.lab:9090/api/v1/status/config` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/status/config", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `http://tsdb.example.lab:9090/api/v1/status/flags` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/status/flags", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `http://tsdb.example.lab:9090/api/v1/status/runtimeinfo` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/status/runtimeinfo", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `http://tsdb.example.lab:9090/api/v1/status/tsdb` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/status/tsdb", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `http://tsdb.example.lab:9090/api/v1/status/walreplay` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/status/walreplay", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `http://tsdb.example.lab:9090/api/v1/targets` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/targets", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": |
| endpoint | `http://tsdb.example.lab:9090/api/v1/targets/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/api/v1/targets/metadata", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `http://tsdb.example.lab:9090/federate` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://tsdb.example.lab:9090", "route": "/federate", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], " |
| endpoint | `https://grafana.example.lab/api/admin/settings` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/api/admin/settings", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `https://grafana.example.lab/api/alertmanager/grafana/api/v2/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/api/alertmanager/grafana/api/v2/status", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct |
| endpoint | `https://grafana.example.lab/api/annotations` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/annotations", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": [], "lists_ru |
| endpoint | `https://grafana.example.lab/api/dashboards/home` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/dashboards/home", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": [], "list |
| endpoint | `https://grafana.example.lab/api/datasources` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/api/datasources", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://grafana.example.lab/api/folders` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/folders", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on |
| endpoint | `https://grafana.example.lab/api/frontend/settings` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/frontend/settings", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": [], "li |
| endpoint | `https://grafana.example.lab/api/login/ping` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/login/ping", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": [], "lists_run |
| endpoint | `https://grafana.example.lab/api/org` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/org", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_ori |
| endpoint | `https://grafana.example.lab/api/orgs` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/orgs", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_or |
| endpoint | `https://grafana.example.lab/api/playlists` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/api/playlists", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `https://grafana.example.lab/api/plugins` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/plugins", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on |
| endpoint | `https://grafana.example.lab/api/search` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/search", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_ |
| endpoint | `https://grafana.example.lab/api/teams/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/api/teams/search", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `https://grafana.example.lab/api/user` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/user", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": {"429": 2}, "attacker_status_direct": null, "in_wordlists": ["cd_api", "cd_backu |
| endpoint | `https://grafana.example.lab/api/users` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/api/users", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": ["cd_api"], "lists_ |
| endpoint | `https://grafana.example.lab/apis` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/apis", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists_r |
| endpoint | `https://grafana.example.lab/healthz` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/healthz", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 5}, "attacker_status_direct": null, "in_wordlists": ["cd_generic", "tech_ |
| endpoint | `https://grafana.example.lab/livez` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/livez", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lis |
| endpoint | `https://grafana.example.lab/login` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/login", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 6}, "attacker_status_direct": null, "in_wordlists": ["cd_generic", "cd_back |
| endpoint | `https://grafana.example.lab/logout` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/logout", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 302, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists |
| endpoint | `https://grafana.example.lab/metrics` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/metrics", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 5}, "attacker_status_direct": null, "in_wordlists": ["cd_backup_config",  |
| endpoint | `https://grafana.example.lab/public/api-merged.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/public/api-merged.json", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://grafana.example.lab/public/openapi3.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/public/openapi3.json", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://grafana.example.lab/readyz` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/readyz", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "li |
| endpoint | `https://grafana.example.lab/signup` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/signup", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 1}, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists |
| endpoint | `https://grafana.example.lab/swagger` | U2 | {"cause_lib": "da_hoi_nhung_nhan_blocked", "origin": "https://grafana.example.lab:443", "route": "/swagger", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"429": 2}, "attacker_status_direct": null, "in_wordlists": ["cd_api"], "lists_ru |
| endpoint | `https://grafana.example.lab/user/password/send-reset-email` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/user/password/send-reset-email", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| exposure | `admin_login:http://objects-admin.example.lab/` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `admin_login:http://tsdb.example.lab:9090/query` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `admin_login:https://grafana.example.lab/login` | U2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/login"} |
| exposure | `api_docs:http://tsdb.example.lab:9090/api/v1/openapi.yaml` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://tsdb.example.lab:9090/api/v1/openapi.yaml"} |
| exposure | `api_docs:https://grafana.example.lab/public/api-merged.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/public/api-merged.json"} |
| exposure | `api_docs:https://grafana.example.lab/public/openapi3.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/public/openapi3.json"} |
| exposure | `api_docs:https://grafana.example.lab/swagger` | U2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/swagger"} |
| exposure | `backup_config:http://tsdb.example.lab:9090/api/v1/status/config` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://tsdb.example.lab:9090/api/v1/status/config"} |
| exposure | `dir_listing:http://shop.example.lab:3000/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://shop.example.lab:3000/encryptionkeys"} |
| exposure | `dir_listing:http://shop.example.lab:3000/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://shop.example.lab:3000/support/logs"} |
| exposure | `metrics_unauth:https://grafana.example.lab/metrics` | U2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/metrics"} |
| exposure | `version_disclosure:http://shop.example.lab:3000/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://shop.example.lab:3000/rest/admin/application-version"} |
| exposure | `version_disclosure:http://tsdb.example.lab:9090/api/v1/status/buildinfo` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://tsdb.example.lab:9090/api/v1/status/buildinfo"} |

## 3b chi tiet theo action

| action | n | muc tieu | don vi | fact moi | GT moi | env_fault |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 1 | 1 | 0 |
| passive_dns | 1 | 1 | 1 | 6 | 4 | 0 |
| dns_brute_small | 1 | 1 | 111 | 6 | 6 | 0 |
| dns_brute_large | 1 | 1 | 2006 | 0 | 0 | 0 |
| ports_web | 4 | 4 | 8 | 0 | 0 | 0 |
| ports_web_alt | 4 | 4 | 28 | 0 | 0 | 0 |
| ports_admin | 4 | 4 | 20 | 0 | 0 | 0 |
| ports_top1000 | 4 | 4 | 4000 | 0 | 0 | 0 |
| http_probe | 12 | 12 | 7 | 13 | 11 | 0 |
| tls_san | 3 | 3 | 3 | 0 | 0 | 0 |
| vhost_enum | 4 | 4 | 204 | 0 | 0 | 1 |
| tech_fingerprint | 6 | 6 | 18 | 1 | 0 | 0 |
| robots_sitemap | 6 | 6 | 12 | 4 | 2 | 0 |
| crawl_shallow | 6 | 6 | 33 | 42 | 16 | 0 |
| openapi_probe | 6 | 6 | 36 | 2 | 1 | 0 |
| js_link_extract | 6 | 6 | 24 | 0 | 0 | 0 |
| crawl_deep | 6 | 6 | 434 | 87 | 38 | 0 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | 0 |
| cd_generic | 6 | 6 | 28488 | 28 | 5 | 0 |
| cd_api | 6 | 6 | 1770 | 20 | 2 | 0 |
| cd_admin | 6 | 6 | 2478 | 2 | 0 | 0 |
| cd_backup_config | 6 | 6 | 15408 | 11 | 4 | 0 |
| cd_tech_specific | 6 | 6 | 1172 | 8 | 1 | 0 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | 0 |
| nuclei_tech | 6 | 6 | 3628 | 0 | 0 | 0 |
| nuclei_exposure_info | 6 | 6 | 2132 | 5 | 0 | 0 |
