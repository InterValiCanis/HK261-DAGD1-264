## 20 bien the

| bien the | app | host/vhost | cong khong chuan | host TLS | RAM MiB | boot s | GT chinh (dom/ip/svc/tech/ep/exp) | GT relaxed ep | waf_protected | do phu oracle |
|---|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | juice, minio, grafana, nginx | 6 | 3000,9000,9001 | 1 | 1111 | 15.2 | 7/4/6/6/117/16 | 124 (+7) | 5 | 117/117 |
| t01-s2 | juice, minio, prometheus, nginx | 6 | 8080,8443,9000,9001 | 4 | 991 | 10.2 | 7/3/7/6/132/18 | 141 (+9) | 5 | 132/132 |
| t01-s3 | juice, minio, prometheus, nginx | 6 | 9000,9001 | 3 | 1048 | 9.5 | 7/3/5/6/120/15 | 129 (+9) | 5 | 120/120 |
| t01-s4 | juice, minio, grafana, nginx | 6 | 8080,8443 | 6 | 1101 | 22.1 | 7/2/5/6/127/19 | 134 (+7) | 5 | 127/127 |
| t01-s5 | juice, minio, prometheus, nginx | 6 | 8080,9090 | 5 | 978 | 8.7 | 7/3/5/6/132/18 | 141 (+9) | 5 | 132/132 |
| t02-s1 | wordpress, ghost, phpmyadmin, nginx | 5 | 8080,8081 | 3 | 1517 | 73.3 | 6/3/5/6/82/19 | 83 (+1) | 0 | 82/82 |
| t02-s2 | wordpress, ghost, adminer, nginx | 5 | 8080,8443 | 3 | 1501 | 71.7 | 6/3/5/7/63/13 | 64 (+1) | 0 | 63/63 |
| t02-s3 | wordpress, ghost, phpmyadmin, nginx | 5 | 2368,8888 | 2 | 1629 | 75.5 | 6/4/5/6/82/14 | 83 (+1) | 0 | 82/82 |
| t02-s4 | wordpress, ghost, adminer, nginx | 5 | 2368,8080 | 3 | 1515 | 46.8 | 6/4/5/7/63/12 | 64 (+1) | 0 | 63/63 |
| t02-s5 | wordpress, ghost, phpmyadmin, nginx | 5 | 8080,8443 | 4 | 1504 | 47.8 | 6/3/5/6/82/14 | 83 (+1) | 0 | 82/82 |
| t03-s1 | prometheus, minio, juice, grafana | 5 | 8080,9000,9001 | 2 | 1097 | 14.3 | 7/3/6/5/153/19 | 163 (+10) | 0 | 153/153 |
| t03-s2 | grafana, minio, juice, prometheus | 5 | 3000,9090 | 1 | 1090 | 14.3 | 7/4/5/5/154/19 | 164 (+10) | 0 | 154/154 |
| t03-s3 | prometheus, minio, juice, grafana | 5 | 8000,9000,9001 | 1 | 1107 | 19.4 | 7/4/6/5/142/16 | 152 (+10) | 12 | 142/142 |
| t03-s4 | prometheus, minio, juice, grafana | 5 | 3000,8080 | 1 | 1070 | 25.0 | 7/3/5/5/154/19 | 164 (+10) | 0 | 154/154 |
| t03-s5 | grafana, minio, juice, prometheus | 5 | 3000,9000,9001,9090 | 1 | 1081 | 23.5 | 7/5/7/5/153/19 | 163 (+10) | 0 | 153/153 |
| t04-s1 | wordpress, grafana, juice, prometheus, adminer | 5 | 8000,8443 | 3 | 1162 | 27.2 | 7/2/5/8/172/30 | 182 (+10) | 0 | 172/172 |
| t04-s2 | wordpress, grafana, juice, prometheus, phpmyadmin | 5 | 3000,8081 | 3 | 1266 | 27.8 | 7/2/5/7/208/29 | 218 (+10) | 0 | 208/208 |
| t04-s3 | wordpress, grafana, juice, prometheus, phpmyadmin | 5 | 8080,8081 | 2 | 1177 | 21.5 | 7/2/5/7/208/35 | 218 (+10) | 0 | 208/208 |
| t04-s4 | wordpress, prometheus, juice, grafana, adminer | 5 | 8000,8443,9090 | 3 | 1162 | 17.8 | 7/2/6/8/189/24 | 199 (+10) | 0 | 189/189 |
| t04-s5 | wordpress, prometheus, juice, grafana, phpmyadmin | 5 | 8000,8080 | 2 | 1170 | 20.4 | 7/2/5/7/209/35 | 219 (+10) | 0 | 209/209 |

## Jaccard trung binh giua cac seed (tuple app, cong, scheme, sau_proxy)

- t01: 0.648 (min 0.333, max 0.875)
- t02: 0.724 (min 0.667, max 0.857)
- t03: 0.832 (min 0.5, max 1.0)
- t04: 0.784 (min 0.571, max 0.889)

## Exposure bi loai
| bien the | n | ly do |
|---|---|---|
| t01-s1 | 1 | admin_login:http://s3-console.example.lab:9001/login (endpoint_not_verified, fp_200) |
| t01-s2 | 1 | admin_login:http://storage-admin.example.lab:9001/login (endpoint_not_verified, fp_200) |
| t01-s3 | 1 | admin_login:http://s3-console.example.lab:9001/login (endpoint_not_verified, fp_200) |
| t01-s4 | 1 | admin_login:https://storage-admin.example.lab/login (endpoint_not_verified, fp_200) |
| t01-s5 | 1 | admin_login:https://console.example.lab/login (endpoint_not_verified, fp_200) |
| t02-s1 | 1 | dir_listing:https://journal.example.lab/wp-includes (verify_condition_failed, 403) |
| t02-s2 | 1 | dir_listing:http://blog.example.lab/wp-includes (verify_condition_failed, 403) |
| t02-s3 | 1 | dir_listing:http://press.example.lab/wp-includes (verify_condition_failed, 403) |
| t02-s4 | 1 | dir_listing:https://blog.example.lab/wp-includes (verify_condition_failed, 403) |
| t02-s5 | 1 | dir_listing:https://press.example.lab/wp-includes (verify_condition_failed, 403) |
| t03-s1 | 1 | admin_login:http://console.example.lab:9001/login (endpoint_not_verified, fp_200) |
| t03-s2 | 1 | admin_login:http://objects-admin.example.lab/login (endpoint_not_verified, fp_200) |
| t03-s3 | 4 | admin_login:http://s3-console.example.lab:9001/login (endpoint_not_verified, fp_200); api_docs:http://monitor.example.lab/swagger (endpoint_waf_protected, rate_limited); api_docs:http://monitor.example.lab/public/openapi3.json (endpoint_waf_protected, rate_limited); api_docs:http://monitor.example.lab/public/api-merged.json (endpoint_waf_protected, rate_limited) |
| t03-s4 | 1 | admin_login:http://storage-admin.example.lab:8080/login (endpoint_not_verified, fp_200) |
| t03-s5 | 1 | admin_login:http://objects-admin.example.lab:9001/login (endpoint_not_verified, fp_200) |
| t04-s1 | 1 | dir_listing:http://press.example.lab/wp-includes (verify_condition_failed, 403) |
| t04-s2 | 1 | dir_listing:https://blog.example.lab/wp-includes (verify_condition_failed, 403) |
| t04-s3 | 1 | dir_listing:https://blog.example.lab/wp-includes (verify_condition_failed, 403) |
| t04-s4 | 1 | dir_listing:https://stories.example.lab/wp-includes (verify_condition_failed, 403) |
| t04-s5 | 1 | dir_listing:https://journal.example.lab/wp-includes (verify_condition_failed, 403) |
