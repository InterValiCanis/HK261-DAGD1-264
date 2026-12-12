# t03 SAU TASK 28 (AIMD theo origin khi 429; quyết SAU khi xem vòng 2) — RESULT 28

Bộ chấm: score.recall (Q1) + neutral/routing như 21d; GT v3 = exports/gt_v3/may-nha/<v>/run1/gt_v3_final.json. A′ không dùng. Hash thư viện: 6f995179. Đạt: macro ≥ 0.85 và run hợp lệ (0 vi phạm tốc độ, 0 restart, 0 bước đồng hồ, 0 gói rớt).

**Đạt 0,85: 1/2** biến thể đã chấm. EV5: min C_lib = 74072 (≥ 50000: đạt).

| biến thể | máy | vòng 1 v3 | **vòng 2 v3** | cận trên R26 | ≥0,85 | hợp lệ | domain_dns | ip | service | technology | endpoint | exposure | C_lib | giờ | worker/nuclei max 1 s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | (chưa có) | | | | | | | | | | | | | | | |
| t01-s2 | (chưa có) | | | | | | | | | | | | | | | |
| t02-s1 | (chưa có) | | | | | | | | | | | | | | | |
| t02-s2 | (chưa có) | | | | | | | | | | | | | | | |
| t03-s1 | azure | 0,7313 | **0,8167** | 0,8271 | chưa | có | 7/7 | 3/3 | 6/6 | 5/5 | 56/112 | 2/5 | 93854 | 2.46 | 41/38 |
| t03-s2 | may-nha | 0,8033 | **0,9317** | 0,9558 | đạt | có | 7/7 | 4/4 | 5/5 | 5/5 | 98/166 | 2/2 | 74072 | 8.87 | 41/38 |
| t04-s1 | (chưa có) | | | | | | | | | | | | | | | |
| t04-s2 | (chưa có) | | | | | | | | | | | | | | | |

## So với cận trên RESULT 26 (mục dự báo thu thêm / ngoài dự báo / mất so vòng 1)

| biến thể | dự báo thu thêm | đạt | chưa đạt | thu ngoài dự báo | mất so vòng 1 |
|---|---|---|---|---|---|
| t03-s1 | 28 | 17 | 11 | 4 | 0 |
| t03-s2 | 97 | 70 | 27 | 3 | 0 |

## Mục dự báo nhưng chưa đạt (theo loại|app)

- endpoint: 37
- exposure: 1

Chi tiết từng mục: summary.json (vs_bound.*, hit, miss).
