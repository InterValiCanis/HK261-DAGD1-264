# Chan doan P4 (ceiling_t04-s2) - taxonomy sha256 2359d58fb480550f

## 3a Recall theo loai (GT chinh)

| bien the | domain_dns | ip | service | technology | endpoint | exposure | macro | pooled |
|---|---|---|---|---|---|---|---|---|
| t04-s2 | 6/7 | 2/2 | 5/5 | 6/7 | 125/208 | 18/29 | 0.8227 | 0.6279 |

### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha

**t04-s2**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| ip | 2 | 2 | 0 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 0 | 1.0 | 1.0 |
| technology | 7 | 6 | 3 | 0 | 0.6667 | 0.8571 |
| endpoint | 208 | 125 | 5057 | 0 | 0.0253 | 0.601 |
| exposure | 29 | 18 | 1423 | 0 | 0.0159 | 0.6207 |

[strict] macro recall (K_eff = 6) = 0.8227; micro recall = 0.6279; U_a=1: -11.5266; U_a=2: -23.8759


## 3b Chi phi theo action (tong 8 bien the; n/muc tieu/don vi/fact moi/muc GT moi)

| action | n | muc tieu | don vi | fact moi | GT moi | GT moi / 1k don vi |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 3 | 3 | 3000.0 |
| passive_dns | 1 | 1 | 1 | 4 | 2 | 2000.0 |
| dns_brute_small | 1 | 1 | 111 | 4 | 4 | 36.04 |
| dns_brute_large | 1 | 1 | 2006 | 0 | 0 | 0.0 |
| ports_web | 2 | 2 | 4 | 0 | 0 | 0.0 |
| ports_web_alt | 2 | 2 | 14 | 0 | 0 | 0.0 |
| ports_admin | 2 | 2 | 10 | 0 | 0 | 0.0 |
| ports_top1000 | 2 | 2 | 2000 | 0 | 0 | 0.0 |
| http_probe | 24 | 24 | 24 | 46 | 17 | 708.33 |
| tls_san | 5 | 5 | 5 | 0 | 0 | 0.0 |
| vhost_enum | 4 | 4 | 408 | 0 | 0 | 0.0 |
| tech_fingerprint | 21 | 21 | 63 | 1 | 0 | 0.0 |
| robots_sitemap | 21 | 21 | 42 | 18 | 4 | 95.24 |
| crawl_shallow | 21 | 21 | 150 | 182 | 27 | 180.0 |
| openapi_probe | 21 | 21 | 126 | 9 | 1 | 7.94 |
| js_link_extract | 15 | 15 | 240 | 0 | 0 | 0.0 |
| crawl_deep | 21 | 21 | 1107 | 509 | 49 | 44.26 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | - |
| cd_generic | 21 | 21 | 99708 | 379 | 19 | 0.19 |
| cd_api | 21 | 21 | 6195 | 357 | 7 | 1.13 |
| cd_admin | 21 | 21 | 8673 | 0 | 0 | 0.0 |
| cd_backup_config | 21 | 21 | 53928 | 1764 | 15 | 0.28 |
| cd_tech_specific | 18 | 18 | 14562 | 3344 | 14 | 0.96 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | - |
| nuclei_tech | 21 | 21 | 12698 | 1 | 0 | 0.0 |
| nuclei_exposure_info | 21 | 21 | 7485 | 37 | 0 | 0.0 |

### Host gia / wildcard

| bien the | wildcard DNS | so ten | tim boi | don vi tieu |
|---|---|---|---|---|
| t04-s2 | False | 2 | {'passive_dns': 2} | 0 |

## 3d Nhan muc truot (bien the x nhan x loai)

| bien the | loai | M4 | U2 | U1 | U3 | M3 | M2 | M1 | unclassified |
|---|---|---|---|---|---|---|---|---|---|
| t04-s2 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t04-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t04-s2 | endpoint | 0 | 0 | 0 | 0 | 0 | 56 | 22 | 5 |
| t04-s2 | exposure | 0 | 0 | 0 | 0 | 0 | 5 | 3 | 3 |

## 3e Recall kha dat

| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |
|---|---|---|---|---|---|
| t04-s2 | 0.8227 | 0.8227 | 0.8227 | 0 | 11 |

## 3d chi tiet t04-s2: moi muc truot dung MOT nhan

| loai | muc | nhan | bang chung |
|---|---|---|---|
| domain_dns | `example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |
| technology | `apache` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |
| endpoint | `http://mysql-admin.example.lab:8081/config.sample.inc.php` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://mysql-admin.example.lab:8081", "route": "/config.sample.inc.php", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, " |
| endpoint | `http://mysql-admin.example.lab:8081/doc` | unclassified | {"cause_lib": "da_hoi_nhung_nhan_redirect", "origin": "http://mysql-admin.example.lab:8081", "route": "/doc", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": {"200": 3, "404": 6, "301": 2, "403": 1}, "attacker_status_direct": null, "in |
| endpoint | `http://mysql-admin.example.lab:8081/libraries` | unclassified | {"cause_lib": "da_hoi_nhung_nhan_redirect", "origin": "http://mysql-admin.example.lab:8081", "route": "/libraries", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": {"200": 1, "404": 2, "301": 1}, "attacker_status_direct": null, "in_wor |
| endpoint | `http://mysql-admin.example.lab:8081/locale` | unclassified | {"cause_lib": "da_hoi_nhung_nhan_redirect", "origin": "http://mysql-admin.example.lab:8081", "route": "/locale", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": {"200": 1, "404": 2, "301": 1}, "attacker_status_direct": null, "in_wordli |
| endpoint | `http://mysql-admin.example.lab:8081/show_config_errors.php` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://mysql-admin.example.lab:8081", "route": "/show_config_errors.php", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null,  |
| endpoint | `http://mysql-admin.example.lab:8081/vendor` | unclassified | {"cause_lib": "da_hoi_nhung_nhan_redirect", "origin": "http://mysql-admin.example.lab:8081", "route": "/vendor", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": {"200": 1, "404": 2, "301": 1}, "attacker_status_direct": null, "in_wordli |
| endpoint | `http://mysql-admin.example.lab:8081/yarn.lock` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://mysql-admin.example.lab:8081", "route": "/yarn.lock", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"200": 2, "404": 2}, "attacker_status_direct": nul |
| endpoint | `http://orders.example.lab:3000/.well-known/passkey-endpoints` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/.well-known/passkey-endpoints", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null |
| endpoint | `http://orders.example.lab:3000/api/Addresss/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/api/Addresss/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `http://orders.example.lab:3000/api/Cards/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/api/Cards/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct |
| endpoint | `http://orders.example.lab:3000/api/Deliverys/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/api/Deliverys/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_di |
| endpoint | `http://orders.example.lab:3000/api/PrivacyRequests` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/api/PrivacyRequests", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `http://orders.example.lab:3000/api/Products/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/api/Products/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `http://orders.example.lab:3000/api/Recycles/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/api/Recycles/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `http://orders.example.lab:3000/encryptionkeys` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/encryptionkeys", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://orders.example.lab:3000/encryptionkeys/jwt.pub` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/encryptionkeys/jwt.pub", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `http://orders.example.lab:3000/encryptionkeys/premium.key` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/encryptionkeys/premium.key", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, " |
| endpoint | `http://orders.example.lab:3000/rest/2fa/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/2fa/status", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `http://orders.example.lab:3000/rest/admin/application-configuration` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/admin/application-configuration", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct |
| endpoint | `http://orders.example.lab:3000/rest/admin/application-version` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/admin/application-version", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": nul |
| endpoint | `http://orders.example.lab:3000/rest/basket/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/basket/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dire |
| endpoint | `http://orders.example.lab:3000/rest/languages` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/languages", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://orders.example.lab:3000/rest/order-history/orders` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/order-history/orders", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `http://orders.example.lab:3000/rest/passkey/credentials` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/passkey/credentials", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `http://orders.example.lab:3000/rest/passkey/register-options` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/passkey/register-options", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null |
| endpoint | `http://orders.example.lab:3000/rest/products/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/products/search", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `http://orders.example.lab:3000/rest/products/{id}/reviews` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/products/{id}/reviews", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_s |
| endpoint | `http://orders.example.lab:3000/rest/tags` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/tags", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [] |
| endpoint | `http://orders.example.lab:3000/rest/track-order/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/track-order/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status |
| endpoint | `http://orders.example.lab:3000/rest/web3/nftMintListen` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/web3/nftMintListen", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `http://orders.example.lab:3000/rest/web3/nftUnlocked` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/rest/web3/nftUnlocked", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `http://orders.example.lab:3000/snippets/fixes/{key}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/snippets/fixes/{key}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_ |
| endpoint | `http://orders.example.lab:3000/snippets/{challenge}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/snippets/{challenge}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_ |
| endpoint | `http://orders.example.lab:3000/support/logs` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/support/logs", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": |
| endpoint | `http://orders.example.lab:3000/support/logs/access.log.{date}` | unclassified | {"cause_lib": "khong_ro", "origin": "http://orders.example.lab:3000", "route": "/support/logs/access.log.{date}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://orders.example.lab:3000/support/logs/audit.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/support/logs/audit.json", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `http://orders.example.lab:3000/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": |
| endpoint | `http://orders.example.lab:3000/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:3000", "route": "/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200,  |
| endpoint | `https://alerting.example.lab/-/healthy` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/-/healthy", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `https://alerting.example.lab/-/quit` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/-/quit", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 405, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], |
| endpoint | `https://alerting.example.lab/-/ready` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/-/ready", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [] |
| endpoint | `https://alerting.example.lab/-/reload` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/-/reload", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 405, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [ |
| endpoint | `https://alerting.example.lab/api/v1/alertmanagers` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/alertmanagers", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://alerting.example.lab/api/v1/alerts` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/alerts", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `https://alerting.example.lab/api/v1/label/__name__/values` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/label/__name__/values", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": nul |
| endpoint | `https://alerting.example.lab/api/v1/labels` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/labels", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `https://alerting.example.lab/api/v1/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/metadata", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `https://alerting.example.lab/api/v1/notifications` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/notifications", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://alerting.example.lab/api/v1/openapi.yaml` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/openapi.yaml", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://alerting.example.lab/api/v1/rules` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/rules", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `https://alerting.example.lab/api/v1/scrape_pools` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/scrape_pools", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://alerting.example.lab/api/v1/status/buildinfo` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/status/buildinfo", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `https://alerting.example.lab/api/v1/status/config` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/status/config", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://alerting.example.lab/api/v1/status/flags` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/status/flags", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://alerting.example.lab/api/v1/status/runtimeinfo` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/status/runtimeinfo", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null,  |
| endpoint | `https://alerting.example.lab/api/v1/status/tsdb` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/status/tsdb", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://alerting.example.lab/api/v1/status/walreplay` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/status/walreplay", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `https://alerting.example.lab/api/v1/targets` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/targets", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `https://alerting.example.lab/api/v1/targets/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/api/v1/targets/metadata", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `https://alerting.example.lab/federate` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://alerting.example.lab:443", "route": "/federate", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [ |
| endpoint | `https://blog.example.lab/?feed=rss2` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/?feed=rss2", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 301, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [],  |
| endpoint | `https://blog.example.lab/wp-json/oembed/1.0` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/oembed/1.0", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/block-types` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/block-types", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/categories` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/categories", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/comments` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/comments", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/media` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/media", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/pages` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/pages", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/plugins` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/plugins", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/search", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/settings` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/settings", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/statuses` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/statuses", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/tags` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/tags", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/taxonomies` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/taxonomies", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/themes` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/themes", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `https://blog.example.lab/wp-json/wp/v2/types` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://blog.example.lab:443", "route": "/wp-json/wp/v2/types", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `https://grafana.example.lab/api/admin/settings` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/api/admin/settings", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `https://grafana.example.lab/api/alertmanager/grafana/api/v2/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/api/alertmanager/grafana/api/v2/status", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct |
| endpoint | `https://grafana.example.lab/api/datasources` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/api/datasources", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://grafana.example.lab/api/playlists` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/api/playlists", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `https://grafana.example.lab/api/teams/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/api/teams/search", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `https://grafana.example.lab/public/api-merged.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/public/api-merged.json", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://grafana.example.lab/public/openapi3.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/public/openapi3.json", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://grafana.example.lab/user/password/send-reset-email` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://grafana.example.lab:443", "route": "/user/password/send-reset-email", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| exposure | `admin_login:https://alerting.example.lab/query` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `api_docs:https://alerting.example.lab/api/v1/openapi.yaml` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://alerting.example.lab/api/v1/openapi.yaml"} |
| exposure | `api_docs:https://blog.example.lab/wp-json` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `api_docs:https://grafana.example.lab/public/api-merged.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/public/api-merged.json"} |
| exposure | `api_docs:https://grafana.example.lab/public/openapi3.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://grafana.example.lab/public/openapi3.json"} |
| exposure | `backup_config:https://alerting.example.lab/api/v1/status/config` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://alerting.example.lab/api/v1/status/config"} |
| exposure | `dir_listing:http://orders.example.lab:3000/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:3000/encryptionkeys"} |
| exposure | `dir_listing:http://orders.example.lab:3000/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:3000/support/logs"} |
| exposure | `version_disclosure:http://mysql-admin.example.lab:8081/composer.json` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `version_disclosure:http://orders.example.lab:3000/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:3000/rest/admin/application-version"} |
| exposure | `version_disclosure:https://alerting.example.lab/api/v1/status/buildinfo` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://alerting.example.lab/api/v1/status/buildinfo"} |

## 3b chi tiet theo action

| action | n | muc tieu | don vi | fact moi | GT moi | env_fault |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 3 | 3 | 0 |
| passive_dns | 1 | 1 | 1 | 4 | 2 | 0 |
| dns_brute_small | 1 | 1 | 111 | 4 | 4 | 0 |
| dns_brute_large | 1 | 1 | 2006 | 0 | 0 | 0 |
| ports_web | 2 | 2 | 4 | 0 | 0 | 0 |
| ports_web_alt | 2 | 2 | 14 | 0 | 0 | 0 |
| ports_admin | 2 | 2 | 10 | 0 | 0 | 0 |
| ports_top1000 | 2 | 2 | 2000 | 0 | 0 | 0 |
| http_probe | 24 | 24 | 24 | 46 | 17 | 0 |
| tls_san | 5 | 5 | 5 | 0 | 0 | 0 |
| vhost_enum | 4 | 4 | 408 | 0 | 0 | 0 |
| tech_fingerprint | 21 | 21 | 63 | 1 | 0 | 0 |
| robots_sitemap | 21 | 21 | 42 | 18 | 4 | 0 |
| crawl_shallow | 21 | 21 | 150 | 182 | 27 | 0 |
| openapi_probe | 21 | 21 | 126 | 9 | 1 | 0 |
| js_link_extract | 15 | 15 | 240 | 0 | 0 | 0 |
| crawl_deep | 21 | 21 | 1107 | 509 | 49 | 0 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | 0 |
| cd_generic | 21 | 21 | 99708 | 379 | 19 | 0 |
| cd_api | 21 | 21 | 6195 | 357 | 7 | 0 |
| cd_admin | 21 | 21 | 8673 | 0 | 0 | 0 |
| cd_backup_config | 21 | 21 | 53928 | 1764 | 15 | 0 |
| cd_tech_specific | 18 | 18 | 14562 | 3344 | 14 | 0 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | 0 |
| nuclei_tech | 21 | 21 | 12698 | 1 | 0 | 0 |
| nuclei_exposure_info | 21 | 21 | 7485 | 37 | 0 | 0 |
