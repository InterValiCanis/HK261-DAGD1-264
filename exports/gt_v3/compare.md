# 21d — So sánh GT A′ với GT v3 (theo biến thể × loại)

Endpoint A′ coi là có trong v3 nếu mẫu route v3 cùng origin khớp route A′ (bộ khớp của bộ chấm). Lý do mục chỉ ở A′ lấy từ audit v3 (tầng + lý do §2.3) hoặc 'không là ứng viên v3'.

| biến thể | loại | A′ | v3 | chỉ A′ | chỉ v3 |
|---|---|---|---|---|---|
| t01-s1 | domain_dns | 7 | 7 | 0 | 0 |
| t01-s1 | ip | 4 | 4 | 0 | 0 |
| t01-s1 | service | 6 | 6 | 0 | 0 |
| t01-s1 | technology | 6 | 6 | 0 | 0 |
| t01-s1 | endpoint | 117 | 66 | 70 | 19 |
| t01-s1 | exposure | 16 | 3 | 13 | 0 |
| t01-s2 | domain_dns | 7 | 7 | 0 | 0 |
| t01-s2 | ip | 3 | 3 | 0 | 0 |
| t01-s2 | service | 7 | 7 | 0 | 0 |
| t01-s2 | technology | 6 | 6 | 0 | 0 |
| t01-s2 | endpoint | 132 | 101 | 56 | 25 |
| t01-s2 | exposure | 18 | 6 | 12 | 0 |
| t02-s1 | domain_dns | 6 | 6 | 0 | 0 |
| t02-s1 | ip | 3 | 3 | 0 | 0 |
| t02-s1 | service | 5 | 5 | 0 | 0 |
| t02-s1 | technology | 6 | 6 | 0 | 0 |
| t02-s1 | endpoint | 82 | 140 | 20 | 92 |
| t02-s1 | exposure | 19 | 9 | 10 | 0 |
| t02-s2 | domain_dns | 6 | 6 | 0 | 0 |
| t02-s2 | ip | 3 | 3 | 0 | 0 |
| t02-s2 | service | 5 | 5 | 0 | 0 |
| t02-s2 | technology | 7 | 7 | 0 | 0 |
| t02-s2 | endpoint | 63 | 116 | 15 | 82 |
| t02-s2 | exposure | 13 | 8 | 5 | 0 |
| t03-s1 | domain_dns | 7 | 7 | 0 | 0 |
| t03-s1 | ip | 3 | 3 | 0 | 0 |
| t03-s1 | service | 6 | 6 | 0 | 0 |
| t03-s1 | technology | 5 | 5 | 0 | 0 |
| t03-s1 | endpoint | 153 | 112 | 75 | 34 |
| t03-s1 | exposure | 19 | 5 | 14 | 0 |
| t03-s2 | domain_dns | 7 | 7 | 0 | 0 |
| t03-s2 | ip | 4 | 4 | 0 | 0 |
| t03-s2 | service | 5 | 5 | 0 | 0 |
| t03-s2 | technology | 5 | 5 | 0 | 0 |
| t03-s2 | endpoint | 154 | 166 | 95 | 107 |
| t03-s2 | exposure | 19 | 2 | 17 | 0 |
| t04-s1 | domain_dns | 7 | 7 | 0 | 0 |
| t04-s1 | ip | 2 | 2 | 0 | 0 |
| t04-s1 | service | 5 | 5 | 0 | 0 |
| t04-s1 | technology | 8 | 8 | 0 | 0 |
| t04-s1 | endpoint | 172 | 173 | 95 | 96 |
| t04-s1 | exposure | 30 | 13 | 17 | 0 |
| t04-s2 | domain_dns | 7 | 7 | 0 | 0 |
| t04-s2 | ip | 2 | 2 | 0 | 0 |
| t04-s2 | service | 5 | 5 | 0 | 0 |
| t04-s2 | technology | 7 | 7 | 0 | 0 |
| t04-s2 | endpoint | 208 | 194 | 84 | 84 |
| t04-s2 | exposure | 29 | 8 | 21 | 0 |

## Lý do mục endpoint chỉ ở A′ (gộp 8 biến thể)

| lý do (rút gọn) | số |
|---|---|
| khong la ung vien v3 (khong co trong R/S/F) | 231 |
| v3 auth_only:auth_401 | 173 |
| v3 undetermined:no_server_log | 43 |
| v3 auth_only:auth_403 | 29 |
| v3 neutral:minio console | 12 |
| v3 not_endpoint:app_404 | 12 |
| v3 neutral_unmapped:param_not_in_map | 6 |
| v3 auth_only:grafana middleware reqSignedIn | 4 |

## Lý do mục exposure chỉ ở A′ (gộp)

| lý do | số |
|---|---|
| tag khong nguon rieng (nhat ky B) | 51 |
| endpoint khong o GT chinh v3 | 41 |
| endpoint o GT chinh v3 nhung luat khong thoa (status/serve-index) | 17 |

## Nguồn mục endpoint chỉ ở v3 (gộp)

| app | nguồn | số |
|---|---|---|
| wordpress | gt_v3_R | 207 |
| grafana | gt_v3_S | 112 |
| juice-shop | gt_v3_R | 76 |
| ghost | gt_v3_R | 73 |
| prometheus | gt_v3_S | 55 |
| minio | gt_v3_S | 10 |
| adminer | gt_v3_F | 4 |
| phpmyadmin | gt_v3_F | 2 |

Chi tiết từng mục: compare.json.
