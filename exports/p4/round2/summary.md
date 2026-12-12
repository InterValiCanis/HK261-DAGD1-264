# Vòng 2 (cuối) — recall theo GT v3 (RESULT 24)

Bộ chấm: score.recall (Q1) + neutral/routing như 21d; GT v3 = exports/gt_v3/may-nha/<v>/run1/gt_v3_final.json. A′ không dùng. Hash thư viện: a6c9576f. Đạt: macro ≥ 0.85 và run hợp lệ (0 vi phạm tốc độ, 0 restart, 0 bước đồng hồ, 0 gói rớt).

**Đạt 0,85: 2/8** biến thể đã chấm. EV5: min C_lib = 72136 (≥ 50000: đạt).

| biến thể | máy | vòng 1 v3 | **vòng 2 v3** | cận trên R26 | ≥0,85 | hợp lệ | domain_dns | ip | service | technology | endpoint | exposure | C_lib | giờ | worker/nuclei max 1 s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | may-nha | 0,7087 | **0,8867** | 0,9069 | đạt | có | 5/7 | 4/4 | 6/6 | 6/6 | 40/66 | 3/3 | 73987 | 0.82 | 41/38 |
| t01-s2 | azure | 0,7611 | **0,8120** | 0,8513 | chưa | có | 6/7 | 3/3 | 7/7 | 6/6 | 52/101 | 3/6 | 128448 | 1.46 | 41/38 |
| t02-s1 | azure | 0,6817 | **0,7003** | 0,7169 | chưa | có | 5/6 | 2/3 | 4/5 | 4/6 | 64/140 | 7/9 | 105608 | 1.86 | 41/40 |
| t02-s2 | azure | 0,8835 | **0,9058** | 0,9230 | đạt | có | 6/6 | 3/3 | 5/5 | 6/7 | 67/116 | 8/8 | 134130 | 1.96 | 41/38 |
| t03-s1 | azure | 0,7313 | **0,7223** | 0,8271 | chưa | có | 7/7 | 3/3 | 6/6 | 5/5 | 15/112 | 1/5 | 93619 | 1.24 | 41/38 |
| t03-s2 | may-nha | 0,8033 | **0,7861** | 0,9558 | chưa | có | 7/7 | 4/4 | 5/5 | 5/5 | 36/166 | 1/2 | 72136 | 0.81 | 41/38 |
| t04-s1 | may-nha | 0,7955 | **0,8328** | 0,8562 | chưa | có | 7/7 | 2/2 | 5/5 | 7/8 | 61/173 | 10/13 | 224624 | 2.14 | 41/38 |
| t04-s2 | may-nha | 0,7900 | **0,8467** | 0,8804 | chưa | có | 7/7 | 2/2 | 5/5 | 6/7 | 116/194 | 5/8 | 211540 | 2.2 | 41/38 |

## So với cận trên RESULT 26 (mục dự báo thu thêm / ngoài dự báo / mất so vòng 1)

| biến thể | dự báo thu thêm | đạt | chưa đạt | thu ngoài dự báo | mất so vòng 1 |
|---|---|---|---|---|---|
| t01-s1 | 23 | 15 | 8 | 0 | 0 |
| t01-s2 | 23 | 15 | 8 | 0 | 0 |
| t02-s1 | 15 | 1 | 14 | 0 | 0 |
| t02-s2 | 14 | 1 | 13 | 1 | 0 |
| t03-s1 | 28 | 1 | 27 | 2 | 24 |
| t03-s2 | 97 | 14 | 83 | 0 | 4 |
| t04-s1 | 27 | 15 | 12 | 0 | 0 |
| t04-s2 | 32 | 16 | 16 | 0 | 0 |

## Mục dự báo nhưng chưa đạt (theo loại|app)

- endpoint: 177
- exposure: 4

Chi tiết từng mục: summary.json (vs_bound.*, hit, miss).
