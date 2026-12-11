# 21d — Recall vòng 0 và vòng 1 chấm lại OFFLINE theo GT v3 (cùng bộ chấm), kèm A′

**Vòng 0 theo v3 = BẢN XẤP XỈ** (sự cố: exports/gt_v3/incident_round0_logs.md). Vòng 0: log thô vòng 0 (build/<v>) đã bị lab dựng GT v3 ghi đè → không tái lập bộ lọc 'gone' của A′; vòng 0 chấm trên dữ liệu ĐÃ COMMIT (fact vòng 0 − fact soft404 theo obs, verified_unlisted như A′), báo cả GT A′ vòng 0 trên CÙNG đầu vào đó để so cùng điều kiện. Cột A′ (dưới..trên) là số đã báo trước (đầu vào đầy đủ).

| biến thể | vòng 0 A′ (dưới..trên, đã báo) | vòng 0 A′ cùng đầu vào | vòng 0 v3 | vòng 1 A′ | vòng 1 v3 | đạt 0,85 (v3, vòng 1) |
|---|---|---|---|---|---|---|
| t01-s1 | 0,6677..0,6677 | 0,6559 | 0,7036 | 0,6687 | 0,7087 | chưa |
| t01-s2 | 0,7567..0,7567 | 0,7582 | 0,7611 | 0,7673 | 0,7611 | chưa |
| t02-s1 | 0,6647..0,6756 | 0,6189 | 0,6192 | 0,7146 (không hợp lệ, tk) | 0,6817 | chưa |
| t02-s2 | 0,8789..0,8930 | 0,8429 | 0,8167 | 0,9455 | 0,8835 | đạt |
| t03-s1 | 0,7844..0,7844 | 0,7729 | 0,7298 | 0,7844 | 0,7313 | chưa |
| t03-s2 | 0,7302..0,7302 | 0,7271 | 0,8023 | 0,7328 | 0,8033 | chưa |
| t04-s1 | 0,8520..0,8607 | 0,8213 | 0,7945 | 0,8553 | 0,7955 | chưa |
| t04-s2 | 0,8371..0,8440 | 0,8090 | 0,7728 | 0,8527 | 0,7900 | chưa |

## Recall vòng 1 theo loại (v3)

| biến thể | domain_dns | ip | service | technology | endpoint | exposure |
|---|---|---|---|---|---|---|
| t01-s1 | 5/7 | 3/4 | 4/6 | 4/6 | 30/66 | 3/3 |
| t01-s2 | 6/7 | 3/3 | 7/7 | 5/6 | 38/101 | 3/6 |
| t02-s1 | 5/6 | 2/3 | 4/5 | 4/6 | 64/140 | 6/9 |
| t02-s2 | 6/6 | 3/3 | 5/5 | 6/7 | 66/116 | 7/8 |
| t03-s1 | 6/7 | 3/3 | 6/6 | 5/5 | 37/112 | 1/5 |
| t03-s2 | 6/7 | 4/4 | 5/5 | 4/5 | 27/166 | 2/2 |
| t04-s1 | 6/7 | 2/2 | 5/5 | 7/8 | 47/173 | 10/13 |
| t04-s2 | 6/7 | 2/2 | 5/5 | 6/7 | 102/194 | 4/8 |

## Mục trượt vòng 1 theo v3 (loại|app → số), cho thiết kế vòng 2

- t01-s1: domain_dns|None=2, endpoint|grafana=5, endpoint|juice-shop=27, endpoint|minio=4, ip|None=1, service|None=2, technology|None=2
- t01-s2: domain_dns|None=1, endpoint|juice-shop=27, endpoint|minio=4, endpoint|prometheus=32, exposure|None=3, technology|None=1
- t02-s1: domain_dns|None=1, endpoint|ghost=38, endpoint|phpmyadmin=14, endpoint|wordpress=24, exposure|None=3, ip|None=1, service|None=1, technology|None=2
- t02-s2: endpoint|ghost=26, endpoint|wordpress=24, exposure|None=1, technology|None=1
- t03-s1: domain_dns|None=1, endpoint|grafana=7, endpoint|juice-shop=30, endpoint|minio=4, endpoint|prometheus=34, exposure|None=4
- t03-s2: domain_dns|None=1, endpoint|grafana=94, endpoint|juice-shop=28, endpoint|minio=17, technology|None=1
- t04-s1: domain_dns|None=1, endpoint|grafana=5, endpoint|juice-shop=28, endpoint|prometheus=33, endpoint|wordpress=60, exposure|None=3, technology|None=1
- t04-s2: domain_dns|None=1, endpoint|grafana=5, endpoint|juice-shop=28, endpoint|phpmyadmin=3, endpoint|prometheus=33, endpoint|wordpress=23, exposure|None=4, technology|None=1

Danh sách mục trượt: recompute.json (miss_v3_round1).
