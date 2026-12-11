# Cận trên vòng 2 theo GT v3 (OFFLINE, lạc quan) — QUYẾT ĐỊNH RESULT 21 mục 4

Bộ trích vòng 2: round2-prep 9c41442 (`attack_worker.js_extract`; ip_sweep trên SWEEP_PORTS [80, 443, 3000, 5000, 8000, 8080, 8443, 9000, 9001]). Kho tài nguyên trích từ image ghim (như RESULT 19): juice-shop 74 file, prometheus 2 file, traefik 2 file, grafana 784 file, wordpress 588 file, ghost 223 file.

**Giả định lạc quan** (cận trên, không tính chi phí/ngân sách): A1 mọi file text công khai của app được tải và mọi đường dẫn phát ra được hỏi (không áp trần 200 file JS/origin); A2 route tham số khớp bằng một id bất kỳ; A3 ip_sweep thấy mọi IP trong allow_cidrs có cổng web mở, sửa DAG làm http_probe mọi cổng mở (technology / header trên service thu thêm); A4 exposure theo endpoint thu được khi endpoint chủ thu được. WordPress/Ghost chỉ phần JS công khai (wp-includes, frontend Ghost); wp-admin không tính; minio/phpMyAdmin/Adminer không có kho.

| biến thể | vòng 1 (v3) | cận trên vòng 2 (v3) | thu thêm | đạt 0,85? | domain_dns | ip | service | technology | endpoint | exposure |
|---|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | 0,7087 | 0,8766 | 21 | đạt | 5/7 | 4/4 | 6/6 | 5/6 | 47/66 | 3/3 |
| t01-s2 | 0,7611 | 0,8236 | 22 | chưa | 6/7 | 3/3 | 7/7 | 5/6 | 59/101 | 4/6 |
| t02-s2 | 0,8835 | 0,9158 | 9 | đạt | 6/6 | 3/3 | 5/5 | 6/7 | 74/116 | 8/8 |
| t03-s1 | 0,7313 | 0,8018 | 26 | chưa | 6/7 | 3/3 | 6/6 | 5/5 | 62/112 | 2/5 |
| t03-s2 | 0,8033 | 0,8866 | 83 | đạt | 6/7 | 4/4 | 5/5 | 4/5 | 110/166 | 2/2 |
| t04-s1 | 0,7955 | 0,8315 | 25 | chưa | 6/7 | 2/2 | 5/5 | 7/8 | 71/173 | 11/13 |
| t04-s2 | 0,7900 | 0,8514 | 25 | đạt | 6/7 | 2/2 | 5/5 | 6/7 | 125/194 | 6/8 |
| t02-s1 (tk) | 0,6817 | 0,7110 | 10 | chưa | 5/6 | 2/3 | 4/5 | 4/6 | 73/140 | 7/9 |

## Mục thu thêm theo nhóm (gộp biến thể hợp lệ)

| nhóm | số |
|---|---|
| not_emitted:prometheus | 109 |
| not_emitted:wordpress | 106 |
| js_v2_path:juice-shop | 78 |
| js_v2_path:grafana | 73 |
| not_emitted:juice-shop | 72 |
| not_emitted:grafana | 43 |
| no_corpus:minio | 29 |
| js_v2_path:prometheus | 23 |
| js_v2_param:juice-shop | 18 |
| not_emitted:ghost | 18 |
| js_v2_path:ghost | 8 |
| exposure_endpoint_gained | 6 |
| no_corpus:phpmyadmin | 3 |
| ip_sweep_service | 2 |
| ip_sweep_ip | 1 |
| dag_probe_technology | 1 |
| js_v2_path:wordpress | 1 |

## Còn trượt sau cận trên (loại|app, gộp hợp lệ)

| loại\|app | số |
|---|---|
| endpoint\|prometheus | 109 |
| endpoint\|wordpress | 106 |
| endpoint\|juice-shop | 72 |
| endpoint\|grafana | 43 |
| endpoint\|minio | 29 |
| endpoint\|ghost | 18 |
| exposure\|None | 9 |
| domain_dns\|None | 7 |
| technology\|None | 6 |
| endpoint\|phpmyadmin | 3 |

Chi tiết mục: r2_bound_v3.json (gained_items).
