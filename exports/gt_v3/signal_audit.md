# TASK 26-6 (a) — tín hiệu có trong dữ liệu thô vòng 1 mà không thành fact (GT v3)

Nguồn: zeek dns.log/http.log + log proxy (caddy/traefik/nginx) của attacker 10.10.250.5 ở vòng 1 (D:/round1_src). HTTPS tới app không qua proxy: không có log.

| biến thể | request attacker có log | 429 |
|---|---|---|
| t01-s1 | 64864 | 0 |
| t01-s2 | 169541 | 0 |
| t02-s2 | 105485 | 0 |
| t03-s1 | 125418 | 27229 |
| t03-s2 | 83950 | 44265 |
| t04-s1 | 216993 | 0 |
| t04-s2 | 205875 | 0 |
| t02-s1 | 97994 | 0 |

## Loại × nguyên nhân × số mục (gộp 8 biến thể)

| loại | nguyên nhân | số |
|---|---|---|
| domain_dns | answered_nodata_not_recorded | 2 |
| domain_dns | no_query | 6 |
| endpoint | got_2xx_not_recorded | 4 |
| endpoint | no_request | 499 |
| endpoint | origin_not_reached | 18 |
| endpoint | rate_limited_429 | 69 |
| endpoint | requested_non2xx | 67 |
| exposure | endpoint_found_rule_not_applied | 7 |
| exposure | endpoint_missed | 9 |
| exposure | header_exposure_origin_missed | 2 |
| ip | no_signal_ip | 2 |
| service | no_signal_ip | 3 |
| technology | no_header_signal_in_logs | 8 |
| technology | server_header_on_non2xx | 1 |

## Mục không phải endpoint

| biến thể | loại | giá trị | nguyên nhân | chi tiết |
|---|---|---|---|---|
| t01-s1 | domain_dns | objects.example.lab | no_query |  |
| t01-s1 | domain_dns | s3-console.example.lab | no_query |  |
| t01-s1 | ip | 10.10.0.68 | no_signal_ip |  |
| t01-s1 | service | 10.10.0.68:9000/http | no_signal_ip |  |
| t01-s1 | service | 10.10.0.68:9001/http | no_signal_ip |  |
| t01-s1 | technology | minio | no_header_signal_in_logs |  |
| t01-s1 | technology | traefik | no_header_signal_in_logs |  |
| t01-s2 | domain_dns | storage-admin.example.lab | no_query |  |
| t01-s2 | technology | traefik | no_header_signal_in_logs |  |
| t01-s2 | exposure | admin_login:https://scrape.example.lab:8443/query | endpoint_found_rule_not_applied |  |
| t01-s2 | exposure | backup_config:https://scrape.example.lab:8443/api/v1/status/config | endpoint_missed |  |
| t01-s2 | exposure | version_disclosure:https://scrape.example.lab:8443/api/v1/status/buildinfo | endpoint_missed |  |
| t02-s2 | technology | apache | no_header_signal_in_logs |  |
| t02-s2 | exposure | api_docs:http://blog.example.lab/wp-json | endpoint_found_rule_not_applied |  |
| t03-s1 | domain_dns | example.lab | answered_nodata_not_recorded | 2 |
| t03-s1 | exposure | admin_login:https://tsdb.example.lab/query | endpoint_found_rule_not_applied |  |
| t03-s1 | exposure | backup_config:https://tsdb.example.lab/api/v1/status/config | endpoint_missed |  |
| t03-s1 | exposure | metrics_unauth:https://store.example.lab/metrics | endpoint_missed |  |
| t03-s1 | exposure | version_disclosure:https://tsdb.example.lab/api/v1/status/buildinfo | endpoint_missed |  |
| t03-s2 | domain_dns | example.lab | answered_nodata_not_recorded | 2 |
| t03-s2 | technology | caddy | server_header_on_non2xx | {429: 26563} |
| t04-s1 | domain_dns | example.lab | no_query |  |
| t04-s1 | technology | apache | no_header_signal_in_logs |  |
| t04-s1 | exposure | admin_login:https://prometheus.example.lab:8443/query | endpoint_found_rule_not_applied |  |
| t04-s1 | exposure | backup_config:https://prometheus.example.lab:8443/api/v1/status/config | endpoint_missed |  |
| t04-s1 | exposure | version_disclosure:https://prometheus.example.lab:8443/api/v1/status/buildinfo | endpoint_missed |  |
| t04-s2 | domain_dns | example.lab | no_query |  |
| t04-s2 | technology | apache | no_header_signal_in_logs |  |
| t04-s2 | exposure | admin_login:https://alerting.example.lab/query | endpoint_found_rule_not_applied |  |
| t04-s2 | exposure | api_docs:https://blog.example.lab/wp-json | endpoint_found_rule_not_applied |  |
| t04-s2 | exposure | backup_config:https://alerting.example.lab/api/v1/status/config | endpoint_missed |  |
| t04-s2 | exposure | version_disclosure:https://alerting.example.lab/api/v1/status/buildinfo | endpoint_missed |  |
| t02-s1 | domain_dns | db-admin.example.lab | no_query |  |
| t02-s1 | ip | 10.10.0.68 | no_signal_ip |  |
| t02-s1 | service | 10.10.0.68:8081/http | no_signal_ip |  |
| t02-s1 | technology | apache | no_header_signal_in_logs |  |
| t02-s1 | technology | phpmyadmin | no_header_signal_in_logs |  |
| t02-s1 | exposure | api_docs:https://journal.example.lab/wp-json | endpoint_found_rule_not_applied |  |
| t02-s1 | exposure | version_disclosure:http://db-admin.example.lab:8081#header:server | header_exposure_origin_missed |  |
| t02-s1 | exposure | version_disclosure:http://db-admin.example.lab:8081#header:x-powered-by | header_exposure_origin_missed |  |

Chú giải: no_request = origin có request của attacker nhưng không hỏi đường dẫn này; origin_not_reached = không có request nào của attacker tới host đó trong log; got_2xx_not_recorded = attacker nhận 2xx nhưng không ghi fact (bộ phân loại Q1/soft-404 hoặc tầng GT khác); rate_limited_429 = chỉ nhận 429 (giới hạn tốc độ của proxy); requested_non2xx = nhận 3xx/4xx/5xx.
