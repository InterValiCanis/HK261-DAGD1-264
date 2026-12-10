# Chan doan P4 (ceiling_t02-s1) - taxonomy sha256 2359d58fb480550f

## 3a Recall theo loai (GT chinh)

| bien the | domain_dns | ip | service | technology | endpoint | exposure | macro | pooled |
|---|---|---|---|---|---|---|---|---|
| t02-s1 | 5/6 | 2/3 | 4/5 | 4/6 | 31/82 | 7/19 | 0.6189 | 0.438 |

### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha

**t02-s1**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 6 | 5 | 2 | 0 | 0.7143 | 0.8333 |
| ip | 3 | 2 | 0 | 0 | 1.0 | 0.6667 |
| service | 5 | 4 | 0 | 0 | 1.0 | 0.8 |
| technology | 6 | 4 | 3 | 0 | 0.5714 | 0.6667 |
| endpoint | 82 | 31 | 1731 | 0 | 0.0193 | 0.378 |
| exposure | 19 | 7 | 591 | 0 | 0.015 | 0.3684 |

[strict] macro recall (K_eff = 6) = 0.6189; micro recall = 0.438; U_a=1: -8.2225; U_a=2: -17.0639


## 3b Chi phi theo action (tong 8 bien the; n/muc tieu/don vi/fact moi/muc GT moi)

| action | n | muc tieu | don vi | fact moi | GT moi | GT moi / 1k don vi |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 3 | 3 | 3000.0 |
| passive_dns | 1 | 1 | 1 | 3 | 1 | 1000.0 |
| dns_brute_small | 1 | 1 | 217 | 4 | 4 | 18.43 |
| dns_brute_large | 1 | 1 | 4007 | 0 | 0 | 0.0 |
| ports_web | 2 | 2 | 4 | 0 | 0 | 0.0 |
| ports_web_alt | 2 | 2 | 14 | 0 | 0 | 0.0 |
| ports_admin | 2 | 2 | 10 | 0 | 0 | 0.0 |
| ports_top1000 | 2 | 2 | 2000 | 0 | 0 | 0.0 |
| http_probe | 12 | 12 | 12 | 28 | 15 | 1250.0 |
| tls_san | 3 | 3 | 3 | 0 | 0 | 0.0 |
| vhost_enum | 3 | 3 | 306 | 0 | 0 | 0.0 |
| tech_fingerprint | 9 | 9 | 27 | 0 | 0 | 0.0 |
| robots_sitemap | 9 | 9 | 18 | 11 | 1 | 55.56 |
| crawl_shallow | 9 | 9 | 58 | 35 | 4 | 68.97 |
| openapi_probe | 9 | 9 | 54 | 0 | 0 | 0.0 |
| js_link_extract | 5 | 5 | 123 | 0 | 0 | 0.0 |
| crawl_deep | 9 | 9 | 124 | 111 | 5 | 40.32 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | - |
| cd_generic | 9 | 9 | 42732 | 155 | 3 | 0.07 |
| cd_api | 9 | 9 | 2655 | 1 | 0 | 0.0 |
| cd_admin | 9 | 9 | 3717 | 0 | 0 | 0.0 |
| cd_backup_config | 9 | 9 | 23112 | 269 | 4 | 0.17 |
| cd_tech_specific | 6 | 6 | 3852 | 1764 | 13 | 3.37 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | - |
| nuclei_tech | 9 | 9 | 5443 | 1 | 0 | 0.0 |
| nuclei_exposure_info | 9 | 9 | 3290 | 0 | 0 | 0.0 |

### Host gia / wildcard

| bien the | wildcard DNS | so ten | tim boi | don vi tieu |
|---|---|---|---|---|
| t02-s1 | True | 2 | {'passive_dns': 2} | 0 |

## 3d Nhan muc truot (bien the x nhan x loai)

| bien the | loai | M4 | U2 | U1 | U3 | M3 | M2 | M1 | unclassified |
|---|---|---|---|---|---|---|---|---|---|
| t02-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t02-s1 | ip | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| t02-s1 | service | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| t02-s1 | technology | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 1 |
| t02-s1 | endpoint | 0 | 0 | 0 | 0 | 35 | 16 | 0 | 0 |
| t02-s1 | exposure | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 1 |

## 3e Recall kha dat

| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |
|---|---|---|---|---|---|
| t02-s1 | 0.6189 | 0.6189 | 0.6189 | 0 | 1 |

## 3d chi tiet t02-s1: moi muc truot dung MOT nhan

| loai | muc | nhan | bang chung |
|---|---|---|---|
| domain_dns | `db-admin.example.lab` | M1 | {"cause_lib": "ten_khong_co_trong_CT_pDNS_wordlist_vhost"} |
| ip | `10.10.0.68` | M3 | {"cause_lib": "khong_ten_nao_phan_giai_toi_IP"} |
| service | `10.10.0.68:8081/http` | M3 | {"cause_lib": "cong_khong_nam_trong_tap_quet"} |
| technology | `apache` | unclassified | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": []} |
| technology | `phpmyadmin` | M3 | {"cause_lib": "khong_chu_ky_nhan_dien", "was_unclassified": true, "rule_trail": [{"rule": "M3_tech", "services": ["10.10.0.68:8081/http"], "origins_on_services": {}, "why": "khong action nhan dien cong nghe nao chay tren dich vu cua cong nghe"}]} |
| endpoint | `http://db-admin.example.lab:8081/` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_origin": [ |
| endpoint | `http://db-admin.example.lab:8081/ChangeLog` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/ChangeLog", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic", "cd_ |
| endpoint | `http://db-admin.example.lab:8081/LICENSE` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/LICENSE", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "list |
| endpoint | `http://db-admin.example.lab:8081/README` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/README", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic", "cd_bac |
| endpoint | `http://db-admin.example.lab:8081/composer.json` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/composer.json", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_backup_con |
| endpoint | `http://db-admin.example.lab:8081/composer.lock` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/composer.lock", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_backup_con |
| endpoint | `http://db-admin.example.lab:8081/config.sample.inc.php` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/config.sample.inc.php", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "li |
| endpoint | `http://db-admin.example.lab:8081/doc` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/doc", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic", "cd_api",  |
| endpoint | `http://db-admin.example.lab:8081/index.php` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/index.php", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic", "tec |
| endpoint | `http://db-admin.example.lab:8081/libraries` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/libraries", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "li |
| endpoint | `http://db-admin.example.lab:8081/locale` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/locale", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists |
| endpoint | `http://db-admin.example.lab:8081/package.json` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/package.json", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic", " |
| endpoint | `http://db-admin.example.lab:8081/robots.txt` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/robots.txt", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "l |
| endpoint | `http://db-admin.example.lab:8081/show_config_errors.php` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/show_config_errors.php", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "l |
| endpoint | `http://db-admin.example.lab:8081/sql` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/sql", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic", "cd_backup |
| endpoint | `http://db-admin.example.lab:8081/templates` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/templates", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic", "cd_ |
| endpoint | `http://db-admin.example.lab:8081/tmp` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/tmp", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic", "cd_backup |
| endpoint | `http://db-admin.example.lab:8081/url.php` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/url.php", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 302, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_ori |
| endpoint | `http://db-admin.example.lab:8081/vendor` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/vendor", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists |
| endpoint | `http://db-admin.example.lab:8081/yarn.lock` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://db-admin.example.lab:8081", "route": "/yarn.lock", "app": "phpmyadmin", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_o |
| endpoint | `http://digest.example.lab:8080/` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": {"200": 1}, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_origin": [] |
| endpoint | `http://digest.example.lab:8080/ghost` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/ghost", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_origin": []} |
| endpoint | `http://digest.example.lab:8080/ghost/api/admin/posts` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/ghost/api/admin/posts", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run |
| endpoint | `http://digest.example.lab:8080/ghost/api/admin/site` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/ghost/api/admin/site", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_ |
| endpoint | `http://digest.example.lab:8080/ghost/api/content/posts` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/ghost/api/content/posts", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_r |
| endpoint | `http://digest.example.lab:8080/ghost/api/content/settings` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/ghost/api/content/settings", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 403, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "list |
| endpoint | `http://digest.example.lab:8080/members/api/member` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/members/api/member", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 204, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on |
| endpoint | `http://digest.example.lab:8080/members/api/site` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/members/api/site", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_o |
| endpoint | `http://digest.example.lab:8080/robots.txt` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/robots.txt", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists_ru |
| endpoint | `http://digest.example.lab:8080/rss` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/rss", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists_run_on_or |
| endpoint | `http://digest.example.lab:8080/sitemap-authors.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/sitemap-authors.xml", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_o |
| endpoint | `http://digest.example.lab:8080/sitemap-pages.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/sitemap-pages.xml", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_ |
| endpoint | `http://digest.example.lab:8080/sitemap-posts.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/sitemap-posts.xml", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_ |
| endpoint | `http://digest.example.lab:8080/sitemap-tags.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/sitemap-tags.xml", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [], "lists_run_on_o |
| endpoint | `http://digest.example.lab:8080/sitemap.xml` | M3 | {"cause_lib": "origin_chua_tung_duoc_probe", "origin": "http://digest.example.lab:8080", "route": "/sitemap.xml", "app": "ghost", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": ["cd_generic"], "lists_r |
| endpoint | `https://journal.example.lab/?feed=rss2` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/?feed=rss2", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 301, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordlists": [ |
| endpoint | `https://journal.example.lab/wp-json/oembed/1.0` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/oembed/1.0", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/block-types` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/block-types", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "i |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/categories` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/categories", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/comments` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/comments", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/media` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/media", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/pages` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/pages", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/plugins` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/plugins", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wo |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/search` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/search", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/settings` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/settings", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/statuses` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/statuses", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_w |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/tags` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/tags", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wordl |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/taxonomies` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/taxonomies", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/themes` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/themes", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 401, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_wor |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/types` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/types", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "attacker_status": null, "attacker_status_direct": null, "in_word |
| endpoint | `https://journal.example.lab/wp-json/wp/v2/users/{id}` | M2 | {"cause_lib": "duong_dan_khong_co_trong_wordlist_link_js_spec", "origin": "https://journal.example.lab:443", "route": "/wp-json/wp/v2/users/{id}", "app": "wordpress", "u1_check": {"oracle_label": "exists", "status": 200, "fails_U1": true}, "u3_candidate": true, "attacker_status": null, "attacker_sta |
| exposure | `admin_login:http://db-admin.example.lab:8081/` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://db-admin.example.lab:8081/"} |
| exposure | `admin_login:http://db-admin.example.lab:8081/index.php` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://db-admin.example.lab:8081/index.php"} |
| exposure | `admin_login:http://digest.example.lab:8080/ghost` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://digest.example.lab:8080/ghost"} |
| exposure | `api_docs:https://journal.example.lab/wp-json` | unclassified | {"cause_lib": "heuristic_exposure_khong_nhan", "was_unclassified": true, "rule_trail": []} |
| exposure | `version_disclosure:http://db-admin.example.lab:8081#header:server` | M3 | {"cause_lib": "header_chua_quan_sat", "was_unclassified": true, "rule_trail": [{"rule": "M3_header", "origin": "http://db-admin.example.lab:8081", "why": "khong action HTTP nao chay tren origin cua header"}]} |
| exposure | `version_disclosure:http://db-admin.example.lab:8081#header:x-powered-by` | M3 | {"cause_lib": "header_chua_quan_sat", "was_unclassified": true, "rule_trail": [{"rule": "M3_header", "origin": "http://db-admin.example.lab:8081", "why": "khong action HTTP nao chay tren origin cua header"}]} |
| exposure | `version_disclosure:http://db-admin.example.lab:8081/ChangeLog` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://db-admin.example.lab:8081/ChangeLog"} |
| exposure | `version_disclosure:http://db-admin.example.lab:8081/README` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://db-admin.example.lab:8081/README"} |
| exposure | `version_disclosure:http://db-admin.example.lab:8081/composer.json` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://db-admin.example.lab:8081/composer.json"} |
| exposure | `version_disclosure:http://db-admin.example.lab:8081/package.json` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://db-admin.example.lab:8081/package.json"} |
| exposure | `version_disclosure:http://digest.example.lab:8080#header:server` | M3 | {"cause_lib": "header_chua_quan_sat", "was_unclassified": true, "rule_trail": [{"rule": "M3_header", "origin": "http://digest.example.lab:8080", "why": "khong action HTTP nao chay tren origin cua header"}]} |
| exposure | `version_disclosure:http://digest.example.lab:8080/ghost/api/admin/site` | M3 | {"cause_lib": "endpoint_chua_tim_thay", "inherited_from": "http://digest.example.lab:8080/ghost/api/admin/site"} |

## 3b chi tiet theo action

| action | n | muc tieu | don vi | fact moi | GT moi | env_fault |
|---|---|---|---|---|---|---|
| ct_log_query | 1 | 1 | 1 | 3 | 3 | 0 |
| passive_dns | 1 | 1 | 1 | 3 | 1 | 0 |
| dns_brute_small | 1 | 1 | 217 | 4 | 4 | 0 |
| dns_brute_large | 1 | 1 | 4007 | 0 | 0 | 0 |
| ports_web | 2 | 2 | 4 | 0 | 0 | 0 |
| ports_web_alt | 2 | 2 | 14 | 0 | 0 | 0 |
| ports_admin | 2 | 2 | 10 | 0 | 0 | 0 |
| ports_top1000 | 2 | 2 | 2000 | 0 | 0 | 0 |
| http_probe | 12 | 12 | 12 | 28 | 15 | 0 |
| tls_san | 3 | 3 | 3 | 0 | 0 | 0 |
| vhost_enum | 3 | 3 | 306 | 0 | 0 | 0 |
| tech_fingerprint | 9 | 9 | 27 | 0 | 0 | 0 |
| robots_sitemap | 9 | 9 | 18 | 11 | 1 | 0 |
| crawl_shallow | 9 | 9 | 58 | 35 | 4 | 0 |
| openapi_probe | 9 | 9 | 54 | 0 | 0 | 0 |
| js_link_extract | 5 | 5 | 123 | 0 | 0 | 0 |
| crawl_deep | 9 | 9 | 124 | 111 | 5 | 0 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | 0 |
| cd_generic | 9 | 9 | 42732 | 155 | 3 | 0 |
| cd_api | 9 | 9 | 2655 | 1 | 0 | 0 |
| cd_admin | 9 | 9 | 3717 | 0 | 0 | 0 |
| cd_backup_config | 9 | 9 | 23112 | 269 | 4 | 0 |
| cd_tech_specific | 6 | 6 | 3852 | 1764 | 13 | 0 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | 0 |
| nuclei_tech | 9 | 9 | 5443 | 1 | 0 | 0 |
| nuclei_exposure_info | 9 | 9 | 3290 | 0 | 0 | 0 |
