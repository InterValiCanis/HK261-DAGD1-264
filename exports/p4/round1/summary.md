# Trần vòng 1 — 8 biến thể (TASK 12, offline)

Nguồn: t01-s1: results/may-nha-20261211, t01-s2: results/may-nha-20261211, t03-s1: results/may-nha-20261211, t03-s2: results/may-nha-20261211, t04-s1: results/azure-20261211, t04-s2: results/azure-20261211, t02-s2: results/oracle-20261211, t02-s1: results/oracle-20261211 (invalid/).

## 12a. Hash thư viện trên 7 run hợp lệ: BẰNG NHAU

- library_config | nuclei_allowlist = `e749e50f8a89|e4a3202cb69a`: t01-s1, t01-s2, t02-s2, t03-s1, t03-s2, t04-s1, t04-s2

merge_results.py (luật hiện có: cùng commit, không partial, đủ biến thể): ok = False
  - results/azure-20261211: commit ceab0b31b419 != plan 1a5fb6c7ac2d
  - results/azure-20261211/t04-s1: run_manifest commit ceab0b31b419 != plan
  - results/azure-20261211/t04-s2: run_manifest commit ceab0b31b419 != plan
  - results/oracle-20261211: commit ceab0b31b419 != plan 1a5fb6c7ac2d
  - results/oracle-20261211: ket qua do dang (partial)
  - results/oracle-20261211/t02-s2: run_manifest commit ceab0b31b419 != plan
  - THIEU: t02-s1 (plan xep oracle)
  -> chỉ lệch commit giữa máy (TASK 8 cho phép), partial/THIẾU do t02-s1 không hợp lệ; hash thư viện không lệch, không biến thể trùng/lạ.

Commit theo máy (TASK 8 cho phép khác nhau vì không đổi GT/thư viện/cách đo): t01-s1 1a5fb6c, t01-s2 1a5fb6c, t02-s1 ceab0b3, t02-s2 ceab0b3, t03-s1 1a5fb6c, t03-s2 1a5fb6c, t04-s1 ceab0b3, t04-s2 ceab0b3

## 12b. Vòng 0 (GT A′, cận dưới..trên) → vòng 1

| biến thể | vòng 0 macro | vòng 1 macro | Δ (so cận trên) | đạt 0,85? | C_lib vòng 1 | worker/Nuclei 1 s | clock_steps | drops | wall thư viện |
|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | 0,6677..0,6677 | 0,6687 | +0,0010 | chưa | 51898 | 41/80 | 0 | 0 | 30m |
| t01-s2 | 0,7567..0,7567 | 0,7673 | +0,0106 | chưa | 128318 | 41/80 | 0 | 0 | 77m |
| t02-s1 | 0,6647..0,6756 | 0,7146 (tk) | +0,0390 | KHÔNG HỢP LỆ | 102144 | 41/82 | 0 | 0 | 90m |
| t02-s2 | 0,8789..0,8930 | 0,9455 | +0,0525 | đạt | 130806 | 41/80 | 0 | 0 | 99m |
| t03-s1 | 0,7844..0,7844 | 0,7844 | 0,0000 | chưa | 93164 | 41/80 | 0 | 0 | 65m |
| t03-s2 | 0,7302..0,7302 | 0,7328 | +0,0026 | chưa | 71519 | 41/80 | 0 | 0 | 39m |
| t04-s1 | 0,8520..0,8607 | 0,8553 | -0,0054 | đạt | 221150 | 41/80 | 0 | 0 | 103m |
| t04-s2 | 0,8371..0,8440 | 0,8527 | +0,0087 | đạt | 210027 | 41/80 | 0 | 0 | 116m |

- t02-s1: khong hop le (toc do #155 nuclei_exposure_info @digest.example.lab:8080: 82 > 81; Oracle + chay lai Azure deu 82) - recall chi tham khao.
- EV5: min C_lib vòng 1 (7 run hợp lệ) = 51898 ≥ 50000 -> đạt.

### Recall theo loại fact (vòng 1, GT chính; tìm/tổng)

| biến thể | domain_dns | ip | service | technology | endpoint | exposure |
|---|---|---|---|---|---|---|
| t01-s1 | 5/7 | 3/4 | 4/6 | 4/6 | 56/95 | 10/16 |
| t01-s2 | 6/7 | 3/3 | 7/7 | 5/6 | 60/128 | 8/18 |
| t02-s1 (tk) | 5/6 | 2/3 | 4/5 | 4/6 | 155/195 | 10/19 |
| t02-s2 | 6/6 | 3/3 | 5/5 | 6/7 | 158/177 | 12/13 |
| t03-s1 | 6/7 | 3/3 | 6/6 | 5/5 | 62/129 | 7/19 |
| t03-s2 | 6/7 | 4/4 | 5/5 | 4/5 | 61/144 | 6/19 |
| t04-s1 | 6/7 | 2/2 | 5/5 | 7/8 | 192/262 | 20/30 |
| t04-s2 | 6/7 | 2/2 | 5/5 | 6/7 | 221/296 | 19/29 |

## 12c. Nhãn trượt (luật đã khoá: p4_diag.label_items + p4_label_rules; không thêm luật)

| biến thể | U1 | U2 | U3 | M1 | M2 | M3 | M4 | unclassified | tổng trượt |
|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | 0 | 0 | 0 | 2 | 36 | 13 | 0 | 1 | 52 |
| t01-s2 | 0 | 0 | 0 | 73 | 0 | 5 | 0 | 2 | 80 |
| t02-s1 (tk) | 0 | 0 | 0 | 1 | 19 | 32 | 0 | 2 | 54 |
| t02-s2 | 0 | 0 | 0 | 0 | 19 | 0 | 0 | 2 | 21 |
| t03-s1 | 0 | 8 | 0 | 32 | 38 | 0 | 0 | 2 | 80 |
| t03-s2 | 0 | 22 | 0 | 30 | 43 | 0 | 0 | 3 | 98 |
| t04-s1 | 0 | 0 | 0 | 26 | 54 | 0 | 0 | 2 | 82 |
| t04-s2 | 0 | 0 | 0 | 29 | 51 | 0 | 0 | 7 | 87 |

### Theo biến thể × loại fact × nhãn

- t01-s1: domain_dns: M1 2; endpoint: M2 31, M3 8; exposure: M2 5, M3 1; ip: M3 1; service: M3 2; technology: M3 1, unclassified 1
- t01-s2: domain_dns: M1 1; endpoint: M1 64, M3 4; exposure: M1 8, M3 1, unclassified 1; technology: unclassified 1
- t02-s1: domain_dns: M1 1; endpoint: M2 19, M3 21; exposure: M3 8, unclassified 1; ip: M3 1; service: M3 1; technology: M3 1, unclassified 1
- t02-s2: endpoint: M2 19; exposure: unclassified 1; technology: unclassified 1
- t03-s1: domain_dns: M1 1; endpoint: M1 28, M2 33, U2 6; exposure: M1 3, M2 5, U2 2, unclassified 2
- t03-s2: domain_dns: M1 1; endpoint: M1 26, M2 38, U2 19; exposure: M1 3, M2 5, U2 3, unclassified 2; technology: unclassified 1
- t04-s1: domain_dns: M1 1; endpoint: M1 22, M2 48; exposure: M1 3, M2 6, unclassified 1; technology: unclassified 1
- t04-s2: domain_dns: M1 1; endpoint: M1 25, M2 46, unclassified 4; exposure: M1 3, M2 5, unclassified 2; technology: unclassified 1

### Top 20 nhóm trượt (nhãn, loại, app/route) trên 8 biến thể

| # | nhãn | loại | nhóm | số |
|---|---|---|---|---|
| 1 | M2 | endpoint | `grafana /public/api-merged.json` | 5 |
| 2 | M2 | endpoint | `grafana /public/openapi3.json` | 5 |
| 3 | M2 | endpoint | `juice-shop /.well-known/passkey-endpoints` | 5 |
| 4 | M2 | endpoint | `juice-shop /api/Addresss/{id}` | 5 |
| 5 | M2 | endpoint | `juice-shop /api/Cards/{id}` | 5 |
| 6 | M2 | endpoint | `juice-shop /api/Deliverys/{id}` | 5 |
| 7 | M2 | endpoint | `juice-shop /api/PrivacyRequests` | 5 |
| 8 | M2 | endpoint | `juice-shop /api/Products/{id}` | 5 |
| 9 | M2 | endpoint | `juice-shop /api/Recycles/{id}` | 5 |
| 10 | M2 | endpoint | `juice-shop /encryptionkeys` | 5 |
| 11 | M2 | endpoint | `juice-shop /encryptionkeys/jwt.pub` | 5 |
| 12 | M2 | endpoint | `juice-shop /rest/2fa/status` | 5 |
| 13 | M2 | endpoint | `juice-shop /rest/admin/application-configuration` | 5 |
| 14 | M2 | endpoint | `juice-shop /rest/admin/application-version` | 5 |
| 15 | M2 | endpoint | `juice-shop /rest/languages` | 5 |
| 16 | M2 | endpoint | `juice-shop /rest/order-history/orders` | 5 |
| 17 | M2 | endpoint | `juice-shop /rest/passkey/credentials` | 5 |
| 18 | M2 | endpoint | `juice-shop /rest/passkey/register-options` | 5 |
| 19 | M2 | endpoint | `juice-shop /rest/products/search` | 5 |
| 20 | M2 | endpoint | `juice-shop /rest/products/{id}/reviews` | 5 |

12d: chỉ số liệu, không đề xuất thay đổi thư viện.
