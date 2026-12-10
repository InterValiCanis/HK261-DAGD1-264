# Chan doan P4 (confirm_t04-s1) - taxonomy sha256 2359d58fb480550f

## 3a Recall theo loai (GT chinh)

| bien the | domain_dns | ip | service | technology | endpoint | exposure | macro | pooled |
|---|---|---|---|---|---|---|---|---|
| t04-s1 | 6/7 | 2/2 | 5/5 | 7/8 | 108/172 | 20/30 | 0.8378 | 0.6607 |

### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha

**t04-s1**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| ip | 2 | 2 | 0 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 0 | 1.0 | 1.0 |
| technology | 8 | 7 | 3 | 0 | 0.7 | 0.875 |
| endpoint | 172 | 108 | 20472 | 0 | 0.0055 | 0.6279 |
| exposure | 30 | 20 | 10877 | 0 | 0.0018 | 0.6667 |

[strict] macro recall (K_eff = 6) = 0.8378; micro recall = 0.6607; U_a=1: -79.5373; U_a=2: -159.9124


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
| http_probe | 24 | 24 | 24 | 58 | 24 | 1000.0 |
| tls_san | 10 | 10 | 10 | 0 | 0 | 0.0 |
| vhost_enum | 4 | 4 | 408 | 0 | 0 | 0.0 |
| tech_fingerprint | 23 | 23 | 69 | 1 | 0 | 0.0 |
| robots_sitemap | 23 | 23 | 46 | 16 | 2 | 43.48 |
| crawl_shallow | 23 | 23 | 127 | 154 | 21 | 165.35 |
| openapi_probe | 23 | 23 | 138 | 43 | 1 | 7.25 |
| js_link_extract | 18 | 18 | 91 | 0 | 0 | 0.0 |
| crawl_deep | 23 | 23 | 1405 | 972 | 49 | 34.88 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | - |
| cd_generic | 23 | 23 | 109204 | 10580 | 10 | 0.09 |
| cd_api | 23 | 23 | 6785 | 2463 | 7 | 1.03 |
| cd_admin | 23 | 23 | 9499 | 800 | 0 | 0.0 |
| cd_backup_config | 23 | 23 | 59064 | 13478 | 9 | 0.15 |
| cd_tech_specific | 19 | 19 | 10652 | 2915 | 16 | 1.5 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | - |
| nuclei_tech | 23 | 23 | 13904 | 1 | 0 | 0.0 |
| nuclei_exposure_info | 23 | 23 | 8227 | 15 | 0 | 0.0 |

### Host gia / wildcard

| bien the | wildcard DNS | so ten | tim boi | don vi tieu |
|---|---|---|---|---|
| t04-s1 | False | 2 | {'passive_dns': 2} | 0 |

## 3d Nhan muc truot (bien the x nhan x loai)

| bien the | loai | M4 | U2 | U1 | U3 | M3 | M2 | M1 | unclassified |
|---|---|---|---|---|---|---|---|---|---|
| t04-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t04-s1 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t04-s1 | endpoint | 0 | 0 | 0 | 0 | 0 | 38 | 25 | 1 |
| t04-s1 | exposure | 0 | 0 | 0 | 0 | 0 | 5 | 4 | 1 |

## 3e Recall kha dat

| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |
|---|---|---|---|---|---|
| t04-s1 | 0.8378 | 0.8378 | 0.8378 | 0 | 11 |

## 3d chi tiet t04-s1: moi muc truot dung MOT nhan

| loai | muc | nhan | bang chung |
|---|---|---|---|
| domain_dns | `example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |
| technology | `apache` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |
| endpoint | `http://orders.example.lab:8000/.well-known/passkey-endpoints` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/.well-known/passkey-endpoints", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null |
| endpoint | `http://orders.example.lab:8000/api/Addresss/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/api/Addresss/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `http://orders.example.lab:8000/api/Cards/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/api/Cards/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct |
| endpoint | `http://orders.example.lab:8000/api/Deliverys/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/api/Deliverys/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_di |
| endpoint | `http://orders.example.lab:8000/api/PrivacyRequests` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/api/PrivacyRequests", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `http://orders.example.lab:8000/api/Products/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/api/Products/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `http://orders.example.lab:8000/api/Recycles/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/api/Recycles/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dir |
| endpoint | `http://orders.example.lab:8000/encryptionkeys` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/encryptionkeys", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://orders.example.lab:8000/encryptionkeys/jwt.pub` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/encryptionkeys/jwt.pub", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `http://orders.example.lab:8000/encryptionkeys/premium.key` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/encryptionkeys/premium.key", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, " |
| endpoint | `http://orders.example.lab:8000/rest/2fa/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/2fa/status", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `http://orders.example.lab:8000/rest/admin/application-configuration` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/admin/application-configuration", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct |
| endpoint | `http://orders.example.lab:8000/rest/admin/application-version` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/admin/application-version", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": nul |
| endpoint | `http://orders.example.lab:8000/rest/basket/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/basket/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_dire |
| endpoint | `http://orders.example.lab:8000/rest/languages` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/languages", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://orders.example.lab:8000/rest/order-history/orders` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/order-history/orders", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `http://orders.example.lab:8000/rest/passkey/credentials` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/passkey/credentials", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `http://orders.example.lab:8000/rest/passkey/register-options` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/passkey/register-options", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null |
| endpoint | `http://orders.example.lab:8000/rest/products/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/products/search", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `http://orders.example.lab:8000/rest/products/{id}/reviews` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/products/{id}/reviews", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_s |
| endpoint | `http://orders.example.lab:8000/rest/tags` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/tags", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [] |
| endpoint | `http://orders.example.lab:8000/rest/track-order/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/track-order/{id}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status |
| endpoint | `http://orders.example.lab:8000/rest/web3/nftMintListen` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/web3/nftMintListen", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `http://orders.example.lab:8000/rest/web3/nftUnlocked` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/rest/web3/nftUnlocked", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `http://orders.example.lab:8000/snippets/fixes/{key}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/snippets/fixes/{key}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_ |
| endpoint | `http://orders.example.lab:8000/snippets/{challenge}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/snippets/{challenge}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_ |
| endpoint | `http://orders.example.lab:8000/support/logs` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/support/logs", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": |
| endpoint | `http://orders.example.lab:8000/support/logs/access.log.{date}` | unclassified | {"cause_lib": "khong_ro", "origin": "http://orders.example.lab:8000", "route": "/support/logs/access.log.{date}", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://orders.example.lab:8000/support/logs/audit.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/support/logs/audit.json", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `http://orders.example.lab:8000/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": |
| endpoint | `http://orders.example.lab:8000/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://orders.example.lab:8000", "route": "/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us", "app": "juice-shop", "u1_check": {"oracle_label": "exists", "status": 200,  |
| endpoint | `http://press.example.lab/?rest_route=/` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://press.example.lab:80", "route": "/?rest_route=/", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [] |
| endpoint | `http://press.example.lab/?rest_route=/wp/v2/posts` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://press.example.lab:80", "route": "/?rest_route=/wp/v2/posts", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `http://press.example.lab/?rest_route=/wp/v2/users` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://press.example.lab:80", "route": "/?rest_route=/wp/v2/users", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://dash.example.lab/api/admin/settings` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://dash.example.lab:443", "route": "/api/admin/settings", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://dash.example.lab/api/alertmanager/grafana/api/v2/status` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://dash.example.lab:443", "route": "/api/alertmanager/grafana/api/v2/status", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct":  |
| endpoint | `https://dash.example.lab/api/datasources` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://dash.example.lab:443", "route": "/api/datasources", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [ |
| endpoint | `https://dash.example.lab/api/playlists` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://dash.example.lab:443", "route": "/api/playlists", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], |
| endpoint | `https://dash.example.lab/api/teams/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://dash.example.lab:443", "route": "/api/teams/search", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `https://dash.example.lab/public/api-merged.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://dash.example.lab:443", "route": "/public/api-merged.json", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `https://dash.example.lab/public/openapi3.json` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://dash.example.lab:443", "route": "/public/openapi3.json", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `https://dash.example.lab/user/password/send-reset-email` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://dash.example.lab:443", "route": "/user/password/send-reset-email", "app": "grafana", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `https://prometheus.example.lab:8443/-/healthy` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/-/healthy", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `https://prometheus.example.lab:8443/-/quit` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/-/quit", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 405, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists":  |
| endpoint | `https://prometheus.example.lab:8443/-/ready` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/-/ready", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": |
| endpoint | `https://prometheus.example.lab:8443/-/reload` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/-/reload", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 405, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `https://prometheus.example.lab:8443/api/v1/alertmanagers` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/alertmanagers", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `https://prometheus.example.lab:8443/api/v1/alerts` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/alerts", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://prometheus.example.lab:8443/api/v1/label/__name__/values` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/label/__name__/values", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct":  |
| endpoint | `https://prometheus.example.lab:8443/api/v1/labels` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/labels", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://prometheus.example.lab:8443/api/v1/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/metadata", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://prometheus.example.lab:8443/api/v1/notifications` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/notifications", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `https://prometheus.example.lab:8443/api/v1/openapi.yaml` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/openapi.yaml", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `https://prometheus.example.lab:8443/api/v1/rules` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/rules", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `https://prometheus.example.lab:8443/api/v1/scrape_pools` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/scrape_pools", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `https://prometheus.example.lab:8443/api/v1/status/buildinfo` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/status/buildinfo", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| endpoint | `https://prometheus.example.lab:8443/api/v1/status/config` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/status/config", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `https://prometheus.example.lab:8443/api/v1/status/flags` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/status/flags", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `https://prometheus.example.lab:8443/api/v1/status/runtimeinfo` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/status/runtimeinfo", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": nul |
| endpoint | `https://prometheus.example.lab:8443/api/v1/status/tsdb` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/status/tsdb", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_ |
| endpoint | `https://prometheus.example.lab:8443/api/v1/status/walreplay` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/status/walreplay", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| endpoint | `https://prometheus.example.lab:8443/api/v1/targets` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/targets", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `https://prometheus.example.lab:8443/api/v1/targets/metadata` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/api/v1/targets/metadata", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, |
| endpoint | `https://prometheus.example.lab:8443/federate` | M1 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://prometheus.example.lab:8443", "route": "/federate", "app": "prometheus", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| exposure | `admin_login:https://prometheus.example.lab:8443/query` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `api_docs:http://press.example.lab/?rest_route=/` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://press.example.lab/?rest_route=/"} |
| exposure | `api_docs:https://dash.example.lab/public/api-merged.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://dash.example.lab/public/api-merged.json"} |
| exposure | `api_docs:https://dash.example.lab/public/openapi3.json` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://dash.example.lab/public/openapi3.json"} |
| exposure | `api_docs:https://prometheus.example.lab:8443/api/v1/openapi.yaml` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://prometheus.example.lab:8443/api/v1/openapi.yaml"} |
| exposure | `backup_config:https://prometheus.example.lab:8443/api/v1/status/config` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://prometheus.example.lab:8443/api/v1/status/config"} |
| exposure | `dir_listing:http://orders.example.lab:8000/encryptionkeys` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:8000/encryptionkeys"} |
| exposure | `dir_listing:http://orders.example.lab:8000/support/logs` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:8000/support/logs"} |
| exposure | `version_disclosure:http://orders.example.lab:8000/rest/admin/application-version` | M2 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://orders.example.lab:8000/rest/admin/application-version"} |
| exposure | `version_disclosure:https://prometheus.example.lab:8443/api/v1/status/buildinfo` | M1 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://prometheus.example.lab:8443/api/v1/status/buildinfo"} |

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
| http_probe | 24 | 24 | 24 | 58 | 24 | 0 |
| tls_san | 10 | 10 | 10 | 0 | 0 | 0 |
| vhost_enum | 4 | 4 | 408 | 0 | 0 | 0 |
| tech_fingerprint | 23 | 23 | 69 | 1 | 0 | 0 |
| robots_sitemap | 23 | 23 | 46 | 16 | 2 | 0 |
| crawl_shallow | 23 | 23 | 127 | 154 | 21 | 0 |
| openapi_probe | 23 | 23 | 138 | 43 | 1 | 0 |
| js_link_extract | 18 | 18 | 91 | 0 | 0 | 0 |
| crawl_deep | 23 | 23 | 1405 | 972 | 49 | 0 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | 0 |
| cd_generic | 23 | 23 | 109204 | 10580 | 10 | 0 |
| cd_api | 23 | 23 | 6785 | 2463 | 7 | 0 |
| cd_admin | 23 | 23 | 9499 | 800 | 0 | 0 |
| cd_backup_config | 23 | 23 | 59064 | 13478 | 9 | 0 |
| cd_tech_specific | 19 | 19 | 10652 | 2915 | 16 | 0 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | 0 |
| nuclei_tech | 23 | 23 | 13904 | 1 | 0 | 0 |
| nuclei_exposure_info | 23 | 23 | 8227 | 15 | 0 | 0 |
