# Chan doan P4 (ceiling_t01-s2) - taxonomy sha256 2359d58fb480550f

## 3a Recall theo loai (GT chinh)

| bien the | domain_dns | ip | service | technology | endpoint | exposure | macro | pooled |
|---|---|---|---|---|---|---|---|---|
| t01-s2 | 6/7 | 3/3 | 7/7 | 5/6 | 62/132 | 7/18 | 0.7582 | 0.5202 |

### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha

**t01-s2**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| ip | 3 | 3 | 0 | 0 | 1.0 | 1.0 |
| service | 7 | 7 | 0 | 0 | 1.0 | 1.0 |
| technology | 6 | 5 | 1 | 0 | 0.8333 | 0.8333 |
| endpoint | 132 | 62 | 49 | 0 | 0.5586 | 0.4697 |
| exposure | 18 | 7 | 8 | 0 | 0.4667 | 0.3889 |

[strict] macro recall (K_eff = 6) = 0.7582; micro recall = 0.5202; U_a=1: 0.5468; U_a=2: 0.3355


## 3b Chi phi theo action (tong 8 bien the; n/muc tieu/don vi/fact moi/muc GT moi)

| action | n | muc tieu | don vi | fact moi | GT moi | GT moi / 1k don vi |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 4 | 4 | 4000.0 |
| passive_dns | 1 | 1 | 1 | 3 | 1 | 1000.0 |
| dns_brute_small | 1 | 1 | 110 | 5 | 5 | 45.45 |
| dns_brute_large | 1 | 1 | 2006 | 0 | 0 | 0.0 |
| ports_web | 3 | 3 | 6 | 0 | 0 | 0.0 |
| ports_web_alt | 3 | 3 | 21 | 0 | 0 | 0.0 |
| ports_admin | 3 | 3 | 15 | 0 | 0 | 0.0 |
| ports_top1000 | 3 | 3 | 3000 | 0 | 0 | 0.0 |
| http_probe | 24 | 24 | 24 | 17 | 15 | 625.0 |
| tls_san | 8 | 8 | 8 | 0 | 0 | 0.0 |
| vhost_enum | 6 | 6 | 612 | 0 | 0 | 0.0 |
| tech_fingerprint | 6 | 6 | 18 | 1 | 0 | 0.0 |
| robots_sitemap | 6 | 6 | 12 | 3 | 1 | 83.33 |
| crawl_shallow | 6 | 6 | 21 | 18 | 14 | 666.67 |
| openapi_probe | 6 | 6 | 36 | 1 | 1 | 27.78 |
| js_link_extract | 4 | 4 | 10 | 0 | 0 | 0.0 |
| crawl_deep | 6 | 6 | 300 | 42 | 37 | 123.33 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | - |
| cd_generic | 6 | 6 | 28488 | 27 | 7 | 0.25 |
| cd_api | 6 | 6 | 1770 | 11 | 0 | 0.0 |
| cd_admin | 6 | 6 | 2478 | 0 | 0 | 0.0 |
| cd_backup_config | 6 | 6 | 15408 | 11 | 4 | 0.26 |
| cd_tech_specific | 4 | 4 | 792 | 4 | 1 | 1.26 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | - |
| nuclei_tech | 6 | 6 | 3630 | 0 | 0 | 0.0 |
| nuclei_exposure_info | 6 | 6 | 2160 | 3 | 0 | 0.0 |

### Host gia / wildcard

| bien the | wildcard DNS | so ten | tim boi | don vi tieu |
|---|---|---|---|---|
| t01-s2 | False | 2 | {'passive_dns': 2} | 0 |

## 3d Nhan muc truot (bien the x nhan x loai)

| bien the | loai | M4 | U2 | U1 | U3 | M3 | M2 | M1 | unclassified |
|---|---|---|---|---|---|---|---|---|---|
| t01-s2 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t01-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t01-s2 | endpoint | 0 | 0 | 0 | 0 | 18 | 29 | 22 | 1 |
| t01-s2 | exposure | 0 | 0 | 0 | 0 | 4 | 3 | 3 | 1 |

## 3e Recall kha dat

| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |
|---|---|---|---|---|---|
| t01-s2 | 0.7582 | 0.7582 | 0.7582 | 0 | 11 |

## 3d chi tiet t01-s2: moi muc truot dung MOT nhan

| loai | muc | nhan | bang chung |
|---|---|---|---|
| domain_dns | `storage-admin.example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |
| technology | `traefik` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |
| endpoint | `http://10.10.0.165:8080/api/entrypoints` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/api/entrypoints", "app": "traefik", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_ori |
| endpoint | `http://10.10.0.165:8080/api/http/middlewares` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/api/http/middlewares", "app": "traefik", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_o |
| endpoint | `http://10.10.0.165:8080/api/http/routers` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/api/http/routers", "app": "traefik", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_or |
| endpoint | `http://10.10.0.165:8080/api/http/services` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/api/http/services", "app": "traefik", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_o |
| endpoint | `http://10.10.0.165:8080/api/overview` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/api/overview", "app": "traefik", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_origin |
| endpoint | `http://10.10.0.165:8080/api/rawdata` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/api/rawdata", "app": "traefik", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_origin" |
| endpoint | `http://10.10.0.165:8080/api/tcp/routers` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/api/tcp/routers", "app": "traefik", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_ori |
| endpoint | `http://10.10.0.165:8080/api/udp/routers` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/api/udp/routers", "app": "traefik", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_ori |
| endpoint | `http://10.10.0.165:8080/api/version` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/api/version", "app": "traefik", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_origin" |
| endpoint | `http://10.10.0.165:8080/dashboard` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://10.10.0.165:8080", "route": "/dashboard", "app": "traefik", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists_run_ |
| endpoint | `http://bucket.example.lab:9000/minio/health/cluster` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://bucket.example.lab:9000", "route": "/minio/health/cluster", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_ |
| endpoint | `http://bucket.example.lab:9000/minio/health/cluster/read` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://bucket.example.lab:9000", "route": "/minio/health/cluster/read", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "l |
| endpoint | `http://bucket.example.lab:9000/minio/health/live` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://bucket.example.lab:9000", "route": "/minio/health/live", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run |
| endpoint | `http://bucket.example.lab:9000/minio/health/ready` | M3 | {"cause_lib": "origin_khong_song_khi_probe_goc", "origin": "http://bucket.example.lab:9000", "route": "/minio/health/ready", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_ru |
| endpoint | `http://storage-admin.example.lab:9001/` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://storage-admin.example.lab:9001", "route": "/", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_origin": [ |
| endpoint | `http://storage-admin.example.lab:9001/api/v1/buckets` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://storage-admin.example.lab:9001", "route": "/api/v1/buckets", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run |
| endpoint | `http://storage-admin.example.lab:9001/api/v1/login` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://storage-admin.example.lab:9001", "route": "/api/v1/login", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_o |
| endpoint | `http://storage-admin.example.lab:9001/api/v1/session` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://storage-admin.example.lab:9001", "route": "/api/v1/session", "app": "minio", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_api"], "l |
| endpoint | `https://orders.example.lab/.well-known/passkey-endpoints` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/.well-known/passkey-endpoints", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null |
| endpoint | `https://orders.example.lab/api/Addresss/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/api/Addresss/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `https://orders.example.lab/api/Cards/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/api/Cards/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct |
| endpoint | `https://orders.example.lab/api/Deliverys/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/api/Deliverys/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_di |
| endpoint | `https://orders.example.lab/api/PrivacyRequests` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/api/PrivacyRequests", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `https://orders.example.lab/api/Products/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/api/Products/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `https://orders.example.lab/api/Recycles/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/api/Recycles/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `https://orders.example.lab/encryptionkeys` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/encryptionkeys", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `https://orders.example.lab/encryptionkeys/jwt.pub` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/encryptionkeys/jwt.pub", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://orders.example.lab/rest/2fa/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/2fa/status", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `https://orders.example.lab/rest/admin/application-configuration` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/admin/application-configuration", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct |
| endpoint | `https://orders.example.lab/rest/admin/application-version` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/admin/application-version", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": nul |
| endpoint | `https://orders.example.lab/rest/basket/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/basket/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dire |
| endpoint | `https://orders.example.lab/rest/languages` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/languages", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `https://orders.example.lab/rest/order-history/orders` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/order-history/orders", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `https://orders.example.lab/rest/passkey/credentials` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/passkey/credentials", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `https://orders.example.lab/rest/passkey/register-options` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/passkey/register-options", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null |
| endpoint | `https://orders.example.lab/rest/products/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/products/search", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://orders.example.lab/rest/products/{id}/reviews` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/products/{id}/reviews", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_s |
| endpoint | `https://orders.example.lab/rest/tags` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/tags", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [] |
| endpoint | `https://orders.example.lab/rest/track-order/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/track-order/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status |
| endpoint | `https://orders.example.lab/rest/web3/nftMintListen` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/web3/nftMintListen", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `https://orders.example.lab/rest/web3/nftUnlocked` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/rest/web3/nftUnlocked", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://orders.example.lab/snippets/fixes/{key}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/snippets/fixes/{key}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_ |
| endpoint | `https://orders.example.lab/snippets/{challenge}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/snippets/{challenge}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_ |
| endpoint | `https://orders.example.lab/support/logs` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/support/logs", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": |
| endpoint | `https://orders.example.lab/support/logs/access.log.{date}` | unclassified | {"cause_lib": "khong_ro", "origin": "https://orders.example.lab:443", "route": "/support/logs/access.log.{date}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `https://orders.example.lab/support/logs/audit.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/support/logs/audit.json", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `https://orders.example.lab/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": |
| endpoint | `https://orders.example.lab/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://orders.example.lab:443", "route": "/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200,  |
| endpoint | `https://scrape.example.lab:8443/-/healthy` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/-/healthy", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [ |
| endpoint | `https://scrape.example.lab:8443/-/quit` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/-/quit", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 405, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [],  |
| endpoint | `https://scrape.example.lab:8443/-/ready` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/-/ready", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], |
| endpoint | `https://scrape.example.lab:8443/-/reload` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/-/reload", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 405, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [] |
| endpoint | `https://scrape.example.lab:8443/api/v1/alertmanagers` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/alertmanagers", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://scrape.example.lab:8443/api/v1/alerts` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/alerts", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `https://scrape.example.lab:8443/api/v1/label/__name__/values` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/label/__name__/values", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null |
| endpoint | `https://scrape.example.lab:8443/api/v1/labels` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/labels", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `https://scrape.example.lab:8443/api/v1/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/metadata", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `https://scrape.example.lab:8443/api/v1/notifications` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/notifications", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://scrape.example.lab:8443/api/v1/openapi.yaml` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/openapi.yaml", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://scrape.example.lab:8443/api/v1/rules` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/rules", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://scrape.example.lab:8443/api/v1/scrape_pools` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/scrape_pools", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://scrape.example.lab:8443/api/v1/status/buildinfo` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/status/buildinfo", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `https://scrape.example.lab:8443/api/v1/status/config` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/status/config", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://scrape.example.lab:8443/api/v1/status/flags` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/status/flags", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://scrape.example.lab:8443/api/v1/status/runtimeinfo` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/status/runtimeinfo", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, " |
| endpoint | `https://scrape.example.lab:8443/api/v1/status/tsdb` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/status/tsdb", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `https://scrape.example.lab:8443/api/v1/status/walreplay` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/status/walreplay", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `https://scrape.example.lab:8443/api/v1/targets` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/targets", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `https://scrape.example.lab:8443/api/v1/targets/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/api/v1/targets/metadata", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `https://scrape.example.lab:8443/federate` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://scrape.example.lab:8443", "route": "/federate", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [] |
| exposure | `admin_login:http://10.10.0.165:8080/dashboard` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://10.10.0.165:8080/dashboard"} |
| exposure | `admin_login:http://storage-admin.example.lab:9001/` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://storage-admin.example.lab:9001/"} |
| exposure | `admin_login:https://scrape.example.lab:8443/query` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `api_docs:https://scrape.example.lab:8443/api/v1/openapi.yaml` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://scrape.example.lab:8443/api/v1/openapi.yaml"} |
| exposure | `backup_config:http://10.10.0.165:8080/api/rawdata` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://10.10.0.165:8080/api/rawdata"} |
| exposure | `backup_config:https://scrape.example.lab:8443/api/v1/status/config` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://scrape.example.lab:8443/api/v1/status/config"} |
| exposure | `dir_listing:https://orders.example.lab/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://orders.example.lab/encryptionkeys"} |
| exposure | `dir_listing:https://orders.example.lab/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://orders.example.lab/support/logs"} |
| exposure | `version_disclosure:http://10.10.0.165:8080/api/version` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://10.10.0.165:8080/api/version"} |
| exposure | `version_disclosure:https://orders.example.lab/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://orders.example.lab/rest/admin/application-version"} |
| exposure | `version_disclosure:https://scrape.example.lab:8443/api/v1/status/buildinfo` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://scrape.example.lab:8443/api/v1/status/buildinfo"} |

## 3b chi tiet theo action

| action | n | muc tieu | don vi | fact moi | GT moi | env_fault |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 4 | 4 | 0 |
| passive_dns | 1 | 1 | 1 | 3 | 1 | 0 |
| dns_brute_small | 1 | 1 | 110 | 5 | 5 | 0 |
| dns_brute_large | 1 | 1 | 2006 | 0 | 0 | 0 |
| ports_web | 3 | 3 | 6 | 0 | 0 | 0 |
| ports_web_alt | 3 | 3 | 21 | 0 | 0 | 0 |
| ports_admin | 3 | 3 | 15 | 0 | 0 | 0 |
| ports_top1000 | 3 | 3 | 3000 | 0 | 0 | 0 |
| http_probe | 24 | 24 | 24 | 17 | 15 | 0 |
| tls_san | 8 | 8 | 8 | 0 | 0 | 0 |
| vhost_enum | 6 | 6 | 612 | 0 | 0 | 0 |
| tech_fingerprint | 6 | 6 | 18 | 1 | 0 | 0 |
| robots_sitemap | 6 | 6 | 12 | 3 | 1 | 0 |
| crawl_shallow | 6 | 6 | 21 | 18 | 14 | 0 |
| openapi_probe | 6 | 6 | 36 | 1 | 1 | 0 |
| js_link_extract | 4 | 4 | 10 | 0 | 0 | 0 |
| crawl_deep | 6 | 6 | 300 | 42 | 37 | 0 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | 0 |
| cd_generic | 6 | 6 | 28488 | 27 | 7 | 0 |
| cd_api | 6 | 6 | 1770 | 11 | 0 | 0 |
| cd_admin | 6 | 6 | 2478 | 0 | 0 | 0 |
| cd_backup_config | 6 | 6 | 15408 | 11 | 4 | 0 |
| cd_tech_specific | 4 | 4 | 792 | 4 | 1 | 0 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | 0 |
| nuclei_tech | 6 | 6 | 3630 | 0 | 0 | 0 |
| nuclei_exposure_info | 6 | 6 | 2160 | 3 | 0 | 0 |
