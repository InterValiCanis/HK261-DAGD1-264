# Cận trên vòng 2 theo GT v3 (OFFLINE, lạc quan) — QUYẾT ĐỊNH RESULT 21 mục 4 + TASK 25 (25a–c) + TASK 26

Thêm TASK 26 (A7–A9): A7 tên gốc NOERROR → domain_dns; A8 api_docs cho chỉ mục REST khi endpoint đã có ở vòng 1; A9 technology từ header trên phản hồi không-2xx (signal_audit) và Traefik qua chứng chỉ mặc định theo IP (kiểm thành phần traefik_cert). Mục 26 chẩn đoán: exports/gt_v3/signal_audit.md.

Bộ trích vòng 2: round2-prep 7fc26d6 (`attack_worker.js_extract`; ip_sweep trên SWEEP_PORTS [80, 443, 3000, 5000, 8000, 8080, 8443, 9000, 9001]). Kho tài nguyên trích từ image ghim (như RESULT 19): juice-shop 74 file, prometheus 2 file, traefik 2 file, grafana 784 file, wordpress 588 file, ghost 223 file.

**Giả định lạc quan** (cận trên, không tính chi phí/ngân sách): A1 mọi file text công khai của app được tải và mọi đường dẫn phát ra được hỏi (không áp trần 200 file JS/origin); A2 route tham số khớp bằng một id bất kỳ; A3 ip_sweep thấy mọi IP trong allow_cidrs có cổng web mở, sửa DAG làm http_probe mọi cổng mở (technology / header trên service thu thêm); A4 exposure theo endpoint thu được khi endpoint chủ thu được. WordPress/Ghost chỉ phần JS công khai (wp-includes, frontend Ghost); wp-admin không tính; minio/phpMyAdmin/Adminer không có kho.

| biến thể | vòng 1 (v3) | cận trên vòng 2 (v3) | thu thêm | đạt 0,85? | domain_dns | ip | service | technology | endpoint | exposure |
|---|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | 0,7087 | 0,9069 | 23 | đạt | 5/7 | 4/4 | 6/6 | 6/6 | 48/66 | 3/3 |
| t01-s2 | 0,7611 | 0,8513 | 23 | đạt | 6/7 | 3/3 | 7/7 | 6/6 | 59/101 | 4/6 |
| t02-s2 | 0,8835 | 0,9230 | 14 | đạt | 6/6 | 3/3 | 5/5 | 6/7 | 79/116 | 8/8 |
| t03-s1 | 0,7313 | 0,8271 | 28 | chưa | 7/7 | 3/3 | 6/6 | 5/5 | 63/112 | 2/5 |
| t03-s2 | 0,8033 | 0,9558 | 97 | đạt | 7/7 | 4/4 | 5/5 | 5/5 | 122/166 | 2/2 |
| t04-s1 | 0,7955 | 0,8562 | 27 | đạt | 7/7 | 2/2 | 5/5 | 7/8 | 72/173 | 11/13 |
| t04-s2 | 0,7900 | 0,8804 | 32 | đạt | 7/7 | 2/2 | 5/5 | 6/7 | 131/194 | 6/8 |
| t02-s1 (tk) | 0,6817 | 0,7169 | 15 | chưa | 5/6 | 2/3 | 4/5 | 4/6 | 78/140 | 7/9 |

## Mục thu thêm theo nhóm (gộp biến thể hợp lệ)

| nhóm | số |
|---|---|
| not_emitted:prometheus | 109 |
| not_emitted:wordpress | 96 |
| js_v2_path:juice-shop | 78 |
| js_v2_path:grafana | 73 |
| not_emitted:juice-shop | 72 |
| no_corpus:minio | 29 |
| not_emitted:grafana | 27 |
| js_v2_path:prometheus | 23 |
| js_v2_param:juice-shop | 18 |
| not_emitted:ghost | 18 |
| openapi_25c:grafana | 16 |
| rest_index_25b:wordpress | 10 |
| js_v2_path:ghost | 8 |
| exposure_endpoint_gained | 6 |
| apex_noerror_26 | 4 |
| no_corpus:phpmyadmin | 3 |
| ip_sweep_service | 2 |
| tls_default_cert_26 | 2 |
| api_docs_rest_index_26 | 2 |
| ip_sweep_ip | 1 |
| dag_probe_technology | 1 |
| header_any_status_26 | 1 |
| js_v2_path:wordpress | 1 |

## Còn trượt sau cận trên (loại|app, gộp hợp lệ)

| loại\|app | số |
|---|---|
| endpoint\|prometheus | 109 |
| endpoint\|wordpress | 96 |
| endpoint\|juice-shop | 72 |
| endpoint\|minio | 29 |
| endpoint\|grafana | 27 |
| endpoint\|ghost | 18 |
| exposure\|None | 9 |
| domain_dns\|None | 3 |
| technology\|None | 3 |
| endpoint\|phpmyadmin | 3 |

## TASK 25: tài liệu API dùng (A5/A6) và ước lượng chi phí

library_config_sha256 (round2-prep): `10257613426afd314c443e12dc8aaba1ce926f90f3a3de438bc946e23e66dabc`

Spec (A6): grafana: /public/api-merged.json (146 GET), /public/openapi3.json (146 GET)

| biến thể | gốc REST (A5) | GET REST | origin JS v1 | Δ JS | Δ extracted_verify | c_max ip_sweep | C_lib v1 | C_lib v2 (ước lượng) | giờ v1 | giờ v2 (ước lượng) |
|---|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | - | - | 2 | 680 | 1113 | 2286 | 51898 | 55977 | 0.5 | 0.68 |
| t01-s2 | - | - | 3 | 0 | 200 | 2286 | 128318 | 130804 | 1.29 | 1.46 |
| t02-s2 | /wp-json/ | 112 | 2 | 490 | 266 | 2286 | 130806 | 133848 | 1.65 | 1.83 |
| t03-s1 | - | - | 4 | 680 | 1157 | 2286 | 93164 | 97287 | 1.09 | 1.27 |
| t03-s2 | - | - | 3 | 680 | 1157 | 2286 | 71519 | 75642 | 0.65 | 0.83 |
| t04-s1 | /?rest_route=/ | 112 | 4 | 1058 | 1378 | 2286 | 221150 | 225872 | 1.72 | 1.9 |
| t04-s2 | /wp-json/ | 112 | 4 | 680 | 1269 | 2286 | 210027 | 214262 | 1.93 | 2.11 |
| t02-s1 | /wp-json/ | 112 | 2 | 112 | 157 | 2286 | 102144 | 104699 | 1.5 | 1.67 |

**Độ nhạy (không đổi luật, CẦN SV quyết):** biến thể permalink trống — attacker thấy chỉ mục REST dạng `/?rest_route=/` (Link của WordPress), GT v3 chấm dạng `/wp-json/…`; nếu coi hai dạng tương đương (cùng handler REST): t04-s1 0,8562 → 0,9131.

Δ JS = file JS trong kho − c_max JS vòng 1 của origin (trần 100 bỏ); Δ extracted_verify = đường dẫn trích (JS + tham số + spec + REST) / origin; giờ v2 = giờ v1 + (Δ JS + Δ extracted)/40 + 1 s × IP trong dải (ip_sweep) + 5,8 phút (Nuclei -rl 19). Lạc quan về số file JS tìm được (A1) -> chi phí là cận TRÊN.

Chi tiết mục: r2_bound_v3.json (gained_items).
