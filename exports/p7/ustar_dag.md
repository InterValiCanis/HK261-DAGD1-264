# TASK 36(e)(f) — U* có ràng buộc tiên quyết DAG; best_fixed_dev theo bao đóng tiên quyết

> phân tích sau phản biện (đã xem dữ liệu) — TASK 36(e)(f); (f) thăm dò

## (e) U*_DAG(B) so với U*(B) hiện hành (không DAG)

| biến thể | nguồn | nhóm rỗng | U*_DAG(1000) / U* / Δ | U*_DAG(2500) / U* / Δ | U*_DAG(5000) / U* / Δ | U*_DAG(10000) / U* / Δ |
|---|---|---|---|---|---|---|
| t01-s1 | vòng 2 gốc | 0/146 | 0.6824 / 0.7505 / -0.0681 | 0.8059 / 0.8059 / 0.0000 | 0.8640 / 0.8640 / 0.0000 | 0.8741 / 0.8741 / 0.0000 |
| t01-s2 | vòng 2 gốc | 0/247 | 0.7727 / 0.7727 / 0.0000 | 0.7727 / 0.7727 / 0.0000 | 0.8021 / 0.8021 / 0.0000 | 0.8054 / 0.8054 / 0.0000 |
| t02-s1 | vòng 2 gốc | 18/188 | 0.6943 / 0.6943 / 0.0000 | 0.6943 / 0.6943 / 0.0000 | 0.6943 / 0.6943 / 0.0000 | 0.6967 / 0.6967 / 0.0000 |
| t02-s2 | vòng 2 gốc | 18/235 | 0.8957 / 0.8957 / 0.0000 | 0.8972 / 0.8972 / 0.0000 | 0.8986 / 0.8986 / 0.0000 | 0.9015 / 0.9015 / 0.0000 |
| t03-s1 | vòng 2 gốc | 0/215 | 0.5228 / 0.6117 / -0.0889 | 0.7149 / 0.7149 / 0.0000 | 0.7149 / 0.7149 / 0.0000 | 0.7193 / 0.7193 / 0.0000 |
| t03-s1 | vòng 2 chạy lại AIMD | 0/218 | 0.5764 / 0.6653 / -0.0889 | 0.7670 / 0.7670 / 0.0000 | 0.7988 / 0.8003 / -0.0015 | 0.8122 / 0.8122 / 0.0000 |
| t03-s2 | vòng 2 gốc | 0/155 | 0.6978 / 0.6978 / 0.0000 | 0.6978 / 0.6978 / 0.0000 | 0.7821 / 0.7821 / 0.0000 | 0.7841 / 0.7841 / 0.0000 |
| t03-s2 | vòng 2 chạy lại AIMD | 0/156 | 0.8143 / 0.8143 / 0.0000 | 0.8424 / 0.8424 / 0.0000 | 0.9267 / 0.9267 / 0.0000 | 0.9297 / 0.9297 / 0.0000 |
| t04-s1 | vòng 2 gốc | 0/420 | 0.8075 / 0.8075 / 0.0000 | 0.8123 / 0.8123 / 0.0000 | 0.8261 / 0.8261 / 0.0000 | 0.8290 / 0.8290 / 0.0000 |
| t04-s2 | vòng 2 gốc | 0/388 | 0.8087 / 0.8087 / 0.0000 | 0.8138 / 0.8138 / 0.0000 | 0.8355 / 0.8355 / 0.0000 | 0.8398 / 0.8398 / 0.0000 |

## (f) best_fixed_dev theo bao đóng tiên quyết (thăm dò; mô phỏng tiền tố trên log vòng 2)

| biến thể | bất biến chuỗi mới | bất biến chuỗi hiện hành | B=1000: V_bao_đóng / V_hiện_hành(mô phỏng) / pilot | B=2500: V_bao_đóng / V_hiện_hành(mô phỏng) / pilot | B=5000: V_bao_đóng / V_hiện_hành(mô phỏng) / pilot | B=10000: V_bao_đóng / V_hiện_hành(mô phỏng) / pilot |
|---|---|---|---|---|---|---|
| t01-s1 | đạt | không: thiếu loại ; sai tiên quyết crawl_shallow,http_probe | 0.5296 / 0.2063 / 0.2063 | 0.5296 / 0.2063 / 0.2063 | 0.5951 / 0.2718 / 0.2718 | 0.5951 / 0.2718 / 0.2718 |
| t01-s2 | đạt | không: thiếu loại ; sai tiên quyết crawl_shallow,http_probe | 0.7432 / 0.3333 / 0.3333 | 0.7432 / 0.3333 / 0.3333 | 0.7432 / 0.3333 / 0.3333 | 0.7432 / 0.3333 / 0.3333 |
| t02-s1 | đạt | không: thiếu loại ; sai tiên quyết crawl_shallow,http_probe | 0.1111 / 0.3705 / 0.2833 | 0.6812 / 0.3705 / 0.2833 | 0.6812 / 0.3705 / 0.2833 | 0.6943 / 0.3705 / 0.2833 |
| t02-s2 | đạt | không: thiếu loại ; sai tiên quyết crawl_shallow,http_probe | 0.1111 / 0.4495 / 0.3667 | 0.8489 / 0.4495 / 0.3667 | 0.8489 / 0.4495 / 0.3667 | 0.8727 / 0.4495 / 0.3667 |
| t03-s1 | đạt | không: thiếu loại ; sai tiên quyết crawl_shallow,http_probe | 0.0714 / 0.2579 / 0.2579 | 0.5460 / 0.2579 / 0.3135 | 0.5460 / 0.3611 / 0.4500 | 0.6840 / 0.3611 / 0.4500 |
| t03-s2 | đạt | không: thiếu loại ; sai tiên quyết crawl_shallow,http_probe | 0.1190 / 0.3667 / 0.3667 | 0.7560 / 0.3667 / 0.3667 | 0.7560 / 0.3667 / 0.3667 | 0.8424 / 0.3667 / 0.3667 |
| t04-s1 | đạt | không: thiếu loại ; sai tiên quyết crawl_shallow,http_probe | 0.1190 / 0.3667 / 0.3667 | 0.7802 / 0.3667 / 0.3667 | 0.7840 / 0.3667 / 0.3667 | 0.7966 / 0.3667 / 0.3667 |
| t04-s2 | đạt | không: thiếu loại ; sai tiên quyết crawl_shallow,http_probe | 0.1190 / 0.3667 / 0.3667 | 0.7835 / 0.3667 / 0.3667 | 0.7904 / 0.3667 / 0.3667 | 0.7904 / 0.3667 / 0.3667 |

Chuỗi (bao đóng):

- t01-s1: ct_log_query → passive_dns → dns_brute_small → ports_admin → http_probe → robots_sitemap → crawl_shallow → crawl_deep → extracted_verify → vhost_enum → crawl_deep_large → openapi_probe → dns_brute_large → cd_api → cd_backup_config → cd_generic
- t01-s2: ct_log_query → passive_dns → dns_brute_small → ports_admin → http_probe → robots_sitemap → crawl_shallow → crawl_deep → extracted_verify → vhost_enum → crawl_deep_large → openapi_probe → dns_brute_large → cd_api → cd_backup_config → cd_generic
- t02-s1: ct_log_query → passive_dns → ip_sweep → dns_brute_small → ports_admin → http_probe → tls_san → robots_sitemap → crawl_shallow → extracted_verify → openapi_probe → dns_brute_large → cd_api → crawl_deep_large → crawl_deep → cd_backup_config → cd_generic
- t02-s2: ct_log_query → passive_dns → ip_sweep → dns_brute_small → ports_admin → http_probe → tls_san → robots_sitemap → crawl_shallow → extracted_verify → openapi_probe → dns_brute_large → cd_api → crawl_deep_large → crawl_deep → cd_backup_config → cd_generic
- t03-s1: ct_log_query → passive_dns → ip_sweep → dns_brute_small → ports_admin → http_probe → tls_san → robots_sitemap → crawl_shallow → crawl_deep → extracted_verify → vhost_enum → crawl_deep_large → openapi_probe → dns_brute_large → cd_api → cd_backup_config → cd_generic
- t03-s2: ct_log_query → passive_dns → ip_sweep → dns_brute_small → ports_admin → http_probe → tls_san → robots_sitemap → crawl_shallow → crawl_deep → extracted_verify → vhost_enum → crawl_deep_large → openapi_probe → dns_brute_large → cd_api → cd_backup_config → cd_generic
- t04-s1: ct_log_query → passive_dns → ip_sweep → dns_brute_small → ports_admin → http_probe → tls_san → robots_sitemap → crawl_shallow → crawl_deep → extracted_verify → crawl_deep_large → openapi_probe → vhost_enum → dns_brute_large → cd_api → cd_backup_config → cd_generic
- t04-s2: ct_log_query → passive_dns → ip_sweep → dns_brute_small → ports_admin → http_probe → tls_san → robots_sitemap → crawl_shallow → crawl_deep → extracted_verify → crawl_deep_large → openapi_probe → vhost_enum → dns_brute_large → cd_api → cd_backup_config → cd_generic
