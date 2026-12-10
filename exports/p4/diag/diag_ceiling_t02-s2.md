# Chan doan P4 (ceiling_t02-s2) - taxonomy sha256 2359d58fb480550f

## 3a Recall theo loai (GT chinh)

| bien the | domain_dns | ip | service | technology | endpoint | exposure | macro | pooled |
|---|---|---|---|---|---|---|---|---|
| t02-s2 | 6/6 | 3/3 | 5/5 | 6/7 | 32/63 | 9/13 | 0.8429 | 0.6289 |

### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha

**t02-s2**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 6 | 6 | 2 | 0 | 0.75 | 1.0 |
| ip | 3 | 3 | 0 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 0 | 1.0 | 1.0 |
| technology | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| endpoint | 63 | 32 | 18326 | 0 | 0.002 | 0.5079 |
| exposure | 13 | 9 | 18439 | 0 | 0.0006 | 0.6923 |

[strict] macro recall (K_eff = 6) = 0.8429; micro recall = 0.6289; U_a=1: -284.1392; U_a=2: -569.1213


## 3b Chi phi theo action (tong 8 bien the; n/muc tieu/don vi/fact moi/muc GT moi)

| action | n | muc tieu | don vi | fact moi | GT moi | GT moi / 1k don vi |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 3 | 3 | 3000.0 |
| passive_dns | 1 | 1 | 1 | 3 | 1 | 1000.0 |
| dns_brute_small | 1 | 1 | 216 | 6 | 6 | 27.78 |
| dns_brute_large | 1 | 1 | 4005 | 0 | 0 | 0.0 |
| ports_web | 3 | 3 | 6 | 0 | 0 | 0.0 |
| ports_web_alt | 3 | 3 | 21 | 0 | 0 | 0.0 |
| ports_admin | 3 | 3 | 15 | 0 | 0 | 0.0 |
| ports_top1000 | 3 | 3 | 3000 | 0 | 0 | 0.0 |
| http_probe | 14 | 14 | 14 | 37 | 21 | 1500.0 |
| tls_san | 6 | 6 | 6 | 0 | 0 | 0.0 |
| vhost_enum | 4 | 4 | 408 | 0 | 0 | 0.0 |
| tech_fingerprint | 12 | 12 | 36 | 0 | 0 | 0.0 |
| robots_sitemap | 12 | 12 | 24 | 18 | 1 | 41.67 |
| crawl_shallow | 12 | 12 | 69 | 44 | 5 | 72.46 |
| openapi_probe | 12 | 12 | 72 | 38 | 0 | 0.0 |
| js_link_extract | 5 | 5 | 122 | 0 | 0 | 0.0 |
| crawl_deep | 12 | 12 | 137 | 111 | 4 | 29.2 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | - |
| cd_generic | 12 | 12 | 56976 | 19165 | 5 | 0.09 |
| cd_api | 12 | 12 | 3540 | 1194 | 0 | 0.0 |
| cd_admin | 12 | 12 | 4956 | 1600 | 0 | 0.0 |
| cd_backup_config | 12 | 12 | 30816 | 9944 | 4 | 0.13 |
| cd_tech_specific | 7 | 7 | 4274 | 4672 | 11 | 2.57 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | - |
| nuclei_tech | 12 | 12 | 7254 | 1 | 0 | 0.0 |
| nuclei_exposure_info | 12 | 12 | 4387 | 0 | 0 | 0.0 |

### Host gia / wildcard

| bien the | wildcard DNS | so ten | tim boi | don vi tieu |
|---|---|---|---|---|
| t02-s2 | True | 2 | {'passive_dns': 2} | 0 |

## 3d Nhan muc truot (bien the x nhan x loai)

| bien the | loai | M4 | U2 | U1 | U3 | M3 | M2 | M1 | unclassified |
|---|---|---|---|---|---|---|---|---|---|
| t02-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t02-s2 | endpoint | 0 | 0 | 0 | 0 | 15 | 16 | 0 | 0 |
| t02-s2 | exposure | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 1 |

## 3e Recall kha dat

| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |
|---|---|---|---|---|---|
| t02-s2 | 0.8429 | 0.8429 | 0.8429 | 0 | 1 |

## 3d chi tiet t02-s2: moi muc truot dung MOT nhan

| loai | muc | nhan | bang chung |
|---|---|---|---|
| technology | `apache` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |
| endpoint | `http://blog.example.lab/?feed=rss2` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/?feed=rss2", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 301, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "l |
| endpoint | `http://blog.example.lab/wp-json/oembed/1.0` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/oembed/1.0", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/block-types` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/block-types", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/categories` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/categories", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/comments` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/comments", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/media` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/media", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/pages` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/pages", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/plugins` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/plugins", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlis |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/search", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/settings` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/settings", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/statuses` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/statuses", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordli |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/tags` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/tags", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists" |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/taxonomies` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/taxonomies", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/themes` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/themes", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlist |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/types` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/types", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists |
| endpoint | `http://blog.example.lab/wp-json/wp/v2/users/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "http://blog.example.lab:80", "route": "/wp-json/wp/v2/users/{id}", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_status_d |
| endpoint | `https://digest.example.lab:8443/` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"200": 1}, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_origin": [ |
| endpoint | `https://digest.example.lab:8443/ghost` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/ghost", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_origin": [] |
| endpoint | `https://digest.example.lab:8443/ghost/api/admin/posts` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/ghost/api/admin/posts", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_ru |
| endpoint | `https://digest.example.lab:8443/ghost/api/admin/site` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/ghost/api/admin/site", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run |
| endpoint | `https://digest.example.lab:8443/ghost/api/content/posts` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/ghost/api/content/posts", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_ |
| endpoint | `https://digest.example.lab:8443/ghost/api/content/settings` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/ghost/api/content/settings", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lis |
| endpoint | `https://digest.example.lab:8443/members/api/member` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/members/api/member", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 204, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_o |
| endpoint | `https://digest.example.lab:8443/members/api/site` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/members/api/site", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_ |
| endpoint | `https://digest.example.lab:8443/robots.txt` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/robots.txt", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists_r |
| endpoint | `https://digest.example.lab:8443/rss` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/rss", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists_run_on_o |
| endpoint | `https://digest.example.lab:8443/sitemap-authors.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/sitemap-authors.xml", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_ |
| endpoint | `https://digest.example.lab:8443/sitemap-pages.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/sitemap-pages.xml", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on |
| endpoint | `https://digest.example.lab:8443/sitemap-posts.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/sitemap-posts.xml", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on |
| endpoint | `https://digest.example.lab:8443/sitemap-tags.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/sitemap-tags.xml", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_ |
| endpoint | `https://digest.example.lab:8443/sitemap.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "https://digest.example.lab:8443", "route": "/sitemap.xml", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists_ |
| exposure | `admin_login:https://digest.example.lab:8443/ghost` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://digest.example.lab:8443/ghost"} |
| exposure | `api_docs:http://blog.example.lab/wp-json` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `version_disclosure:https://digest.example.lab:8443#header:server` | M3 | {"cause_lib": "header_chua_quan_sat", "was_unclassified": true, "rule_trail": [{"rule": "M3_header", "origin": "https://digest.example.lab:8443", "why": "khong action HTTP nao chay tren origin cua header"}]} |
| exposure | `version_disclosure:https://digest.example.lab:8443/ghost/api/admin/site` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "https://digest.example.lab:8443/ghost/api/admin/site"} |

## 3b chi tiet theo action

| action | n | muc tieu | don vi | fact moi | GT moi | env_fault |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 3 | 3 | 0 |
| passive_dns | 1 | 1 | 1 | 3 | 1 | 0 |
| dns_brute_small | 1 | 1 | 216 | 6 | 6 | 0 |
| dns_brute_large | 1 | 1 | 4005 | 0 | 0 | 0 |
| ports_web | 3 | 3 | 6 | 0 | 0 | 0 |
| ports_web_alt | 3 | 3 | 21 | 0 | 0 | 0 |
| ports_admin | 3 | 3 | 15 | 0 | 0 | 0 |
| ports_top1000 | 3 | 3 | 3000 | 0 | 0 | 0 |
| http_probe | 14 | 14 | 14 | 37 | 21 | 0 |
| tls_san | 6 | 6 | 6 | 0 | 0 | 0 |
| vhost_enum | 4 | 4 | 408 | 0 | 0 | 0 |
| tech_fingerprint | 12 | 12 | 36 | 0 | 0 | 0 |
| robots_sitemap | 12 | 12 | 24 | 18 | 1 | 0 |
| crawl_shallow | 12 | 12 | 69 | 44 | 5 | 0 |
| openapi_probe | 12 | 12 | 72 | 38 | 0 | 0 |
| js_link_extract | 5 | 5 | 122 | 0 | 0 | 0 |
| crawl_deep | 12 | 12 | 137 | 111 | 4 | 0 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | 0 |
| cd_generic | 12 | 12 | 56976 | 19165 | 5 | 0 |
| cd_api | 12 | 12 | 3540 | 1194 | 0 | 0 |
| cd_admin | 12 | 12 | 4956 | 1600 | 0 | 0 |
| cd_backup_config | 12 | 12 | 30816 | 9944 | 4 | 0 |
| cd_tech_specific | 7 | 7 | 4274 | 4672 | 11 | 0 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | 0 |
| nuclei_tech | 12 | 12 | 7254 | 1 | 0 | 0 |
| nuclei_exposure_info | 12 | 12 | 4387 | 0 | 0 | 0 |
