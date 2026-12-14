# KPI lineage (TASK 30c) — Mô tả đề tài §IV: ≥ 95% fact có chuỗi nguồn gốc đầy đủ

> pilot P7 đủ 288/288 (results/may-nha-pilot-20261212 + results/azure-pilot-20261212)

Chuỗi: fact → action_id (E1) → raw digest obs_sha (E2) → bản ghi audit (E3) + đóng chuỗi (verify + neo trong run_manifest). Quan sát thô chỉ lưu dưới dạng digest (không lưu thân) — E2 kiểm sự có mặt của digest, không tính lại được từ dữ liệu thô.

- **pilot P7**: 288 run (0 NA), fact đạt 98870/98927 = **0,9994**; run có tỉ lệ < 95%: 2; run chuỗi audit hỏng/neo lệch: 0.
- **vòng 2**: 8 run (0 NA), fact đạt 115937/115938 = **1,0000**; run có tỉ lệ < 95%: 0; run chuỗi audit hỏng/neo lệch: 0.
- **vòng 2 AIMD**: 2 run (0 NA), fact đạt 33462/33462 = **1,0000**; run có tỉ lệ < 95%: 0; run chuỗi audit hỏng/neo lệch: 0.
- **Tổng**: fact đạt 248269/248327 = **0,9998** (KPI ≥ 0.95: ĐẠT).

| nhóm | biến thể | run | fact | E1 | E2 | E3 | verify | neo | tỉ lệ |
|---|---|---|---|---|---|---|---|---|---|
| vòng 2 | t01-s1 | library | 8408 | 8408 | 8407 | 8407 | ok | ok | 0,9999 |
| vòng 2 | t01-s2 | library | 16573 | 16573 | 16573 | 16573 | ok | ok | 1,0000 |
| vòng 2 | t02-s1 | library | 2853 | 2853 | 2853 | 2853 | ok | ok | 1,0000 |
| vòng 2 | t02-s2 | library | 37321 | 37321 | 37321 | 37321 | ok | ok | 1,0000 |
| vòng 2 | t03-s1 | library | 24934 | 24934 | 24934 | 24934 | ok | ok | 1,0000 |
| vòng 2 | t03-s2 | library | 444 | 444 | 444 | 444 | ok | ok | 1,0000 |
| vòng 2 | t04-s1 | library | 20124 | 20124 | 20124 | 20124 | ok | ok | 1,0000 |
| vòng 2 | t04-s2 | library | 5281 | 5281 | 5281 | 5281 | ok | ok | 1,0000 |
| vòng 2 AIMD | t03-s1 | library | 24725 | 24725 | 24725 | 24725 | ok | ok | 1,0000 |
| vòng 2 AIMD | t03-s2 | library | 8737 | 8737 | 8737 | 8737 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | best_fixed_dev | 11 | 11 | 11 | 11 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | best_fixed_dev_fill_B1000 | 9 | 9 | 9 | 9 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | best_fixed_dev_fill_B10000 | 11 | 11 | 11 | 11 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | best_fixed_dev_fill_B2500 | 9 | 9 | 9 | 9 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | best_fixed_dev_fill_B5000 | 11 | 11 | 11 | 11 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | dp_privileged_B1000 | 7 | 7 | 7 | 7 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | dp_privileged_B10000 | 14 | 14 | 13 | 13 | ok | ok | 0,9286 |
| pilot P7 | t01-s1 | dp_privileged_B2500 | 7 | 7 | 7 | 7 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | dp_privileged_B5000 | 7 | 7 | 7 | 7 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | eps_greedy_B1000 | 35 | 35 | 35 | 35 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | eps_greedy_B10000 | 539 | 539 | 538 | 538 | ok | ok | 0,9981 |
| pilot P7 | t01-s1 | eps_greedy_B2500 | 35 | 35 | 35 | 35 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | eps_greedy_B5000 | 67 | 67 | 67 | 67 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | fixed_all | 187 | 187 | 186 | 186 | ok | ok | 0,9947 |
| pilot P7 | t01-s1 | greedy_static_B1000 | 40 | 40 | 40 | 40 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | greedy_static_B10000 | 131 | 131 | 131 | 131 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | greedy_static_B2500 | 49 | 49 | 49 | 49 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | greedy_static_B5000 | 81 | 81 | 81 | 81 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | linucb_cost_only_B1000 | 17 | 17 | 17 | 17 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | linucb_cost_only_B10000 | 174 | 174 | 173 | 173 | ok | ok | 0,9943 |
| pilot P7 | t01-s1 | linucb_cost_only_B2500 | 56 | 56 | 53 | 53 | ok | ok | 0,9464 |
| pilot P7 | t01-s1 | linucb_cost_only_B5000 | 88 | 88 | 87 | 87 | ok | ok | 0,9886 |
| pilot P7 | t01-s1 | oracle_fixed_B1000 | 7 | 7 | 7 | 7 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | oracle_fixed_B10000 | 100 | 100 | 97 | 97 | ok | ok | 0,9700 |
| pilot P7 | t01-s1 | oracle_fixed_B2500 | 74 | 74 | 71 | 71 | ok | ok | 0,9595 |
| pilot P7 | t01-s1 | oracle_fixed_B5000 | 89 | 89 | 86 | 86 | ok | ok | 0,9663 |
| pilot P7 | t01-s1 | passive_only | 3 | 3 | 3 | 3 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | random_fill_B1000 | 17 | 17 | 17 | 17 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | random_fill_B10000 | 110 | 110 | 109 | 109 | ok | ok | 0,9909 |
| pilot P7 | t01-s1 | random_fill_B2500 | 292 | 292 | 289 | 289 | ok | ok | 0,9897 |
| pilot P7 | t01-s1 | random_fill_B5000 | 287 | 287 | 284 | 284 | ok | ok | 0,9895 |
| pilot P7 | t01-s1 | ucb_B1000 | 39 | 39 | 39 | 39 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | ucb_B10000 | 794 | 794 | 793 | 793 | ok | ok | 0,9987 |
| pilot P7 | t01-s1 | ucb_B2500 | 85 | 85 | 85 | 85 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | ucb_B5000 | 91 | 91 | 91 | 91 | ok | ok | 1,0000 |
| pilot P7 | t01-s1 | workflow_reproduced | 32 | 32 | 32 | 32 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | best_fixed_dev | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | best_fixed_dev_fill_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | best_fixed_dev_fill_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | best_fixed_dev_fill_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | best_fixed_dev_fill_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | dp_privileged_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | dp_privileged_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | dp_privileged_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | dp_privileged_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | eps_greedy_B1000 | 833 | 833 | 833 | 833 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | eps_greedy_B10000 | 5082 | 5082 | 5082 | 5082 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | eps_greedy_B2500 | 1678 | 1678 | 1678 | 1678 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | eps_greedy_B5000 | 779 | 779 | 779 | 779 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | fixed_all | 258 | 258 | 258 | 258 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | greedy_static_B1000 | 340 | 340 | 340 | 340 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | greedy_static_B10000 | 1486 | 1486 | 1486 | 1486 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | greedy_static_B2500 | 352 | 352 | 352 | 352 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | greedy_static_B5000 | 340 | 340 | 340 | 340 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | linucb_cost_only_B1000 | 89 | 89 | 89 | 89 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | linucb_cost_only_B10000 | 4983 | 4983 | 4983 | 4983 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | linucb_cost_only_B2500 | 101 | 101 | 99 | 99 | ok | ok | 0,9802 |
| pilot P7 | t02-s2 | linucb_cost_only_B5000 | 761 | 761 | 761 | 761 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | oracle_fixed_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | oracle_fixed_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | oracle_fixed_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | oracle_fixed_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | passive_only | 6 | 6 | 6 | 6 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | random_fill_B1000 | 215 | 215 | 215 | 215 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | random_fill_B10000 | 7101 | 7101 | 7099 | 7099 | ok | ok | 0,9997 |
| pilot P7 | t02-s2 | random_fill_B2500 | 168 | 168 | 168 | 168 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | random_fill_B5000 | 333 | 333 | 331 | 331 | ok | ok | 0,9940 |
| pilot P7 | t02-s2 | ucb_B1000 | 758 | 758 | 758 | 758 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | ucb_B10000 | 4975 | 4975 | 4975 | 4975 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | ucb_B2500 | 1586 | 1586 | 1586 | 1586 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | ucb_B5000 | 758 | 758 | 758 | 758 | ok | ok | 1,0000 |
| pilot P7 | t02-s2 | workflow_reproduced | 235 | 235 | 235 | 235 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | best_fixed_dev | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | best_fixed_dev_fill_B1000 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | best_fixed_dev_fill_B10000 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | best_fixed_dev_fill_B2500 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | best_fixed_dev_fill_B5000 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | dp_privileged_B1000 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | dp_privileged_B10000 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | dp_privileged_B2500 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | dp_privileged_B5000 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | eps_greedy_B1000 | 77 | 77 | 77 | 77 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | eps_greedy_B10000 | 424 | 424 | 424 | 424 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | eps_greedy_B2500 | 69 | 69 | 69 | 69 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | eps_greedy_B5000 | 104 | 104 | 104 | 104 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | fixed_all | 472 | 472 | 472 | 472 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | greedy_static_B1000 | 112 | 112 | 112 | 112 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | greedy_static_B10000 | 747 | 747 | 747 | 747 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | greedy_static_B2500 | 534 | 534 | 534 | 534 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | greedy_static_B5000 | 534 | 534 | 534 | 534 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | linucb_cost_only_B1000 | 49 | 49 | 49 | 49 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | linucb_cost_only_B10000 | 2529 | 2529 | 2529 | 2529 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | linucb_cost_only_B2500 | 40 | 40 | 38 | 38 | ok | ok | 0,9500 |
| pilot P7 | t03-s2 | linucb_cost_only_B5000 | 498 | 498 | 498 | 498 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | oracle_fixed_B1000 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | oracle_fixed_B10000 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | oracle_fixed_B2500 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | oracle_fixed_B5000 | 14 | 14 | 14 | 14 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | passive_only | 7 | 7 | 7 | 7 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | random_fill_B1000 | 86 | 86 | 86 | 86 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | random_fill_B10000 | 753 | 753 | 753 | 753 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | random_fill_B2500 | 50 | 50 | 50 | 50 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | random_fill_B5000 | 66 | 66 | 66 | 66 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | ucb_B1000 | 87 | 87 | 87 | 87 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | ucb_B10000 | 97 | 97 | 97 | 97 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | ucb_B2500 | 85 | 85 | 85 | 85 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | ucb_B5000 | 98 | 98 | 98 | 98 | ok | ok | 1,0000 |
| pilot P7 | t03-s2 | workflow_reproduced | 35 | 35 | 35 | 35 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | best_fixed_dev | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | best_fixed_dev_fill_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | best_fixed_dev_fill_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | best_fixed_dev_fill_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | best_fixed_dev_fill_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | dp_privileged_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | dp_privileged_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | dp_privileged_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | dp_privileged_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | fixed_all | 780 | 780 | 780 | 780 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | passive_only | 7 | 7 | 7 | 7 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | workflow_reproduced | 278 | 278 | 278 | 278 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | best_fixed_dev | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | best_fixed_dev_fill_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | best_fixed_dev_fill_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | best_fixed_dev_fill_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | best_fixed_dev_fill_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | dp_privileged_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | dp_privileged_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | dp_privileged_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | dp_privileged_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | eps_greedy_B1000 | 86 | 86 | 86 | 86 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | eps_greedy_B10000 | 109 | 109 | 109 | 109 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | eps_greedy_B2500 | 106 | 106 | 106 | 106 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | eps_greedy_B5000 | 87 | 87 | 87 | 87 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | fixed_all | 168 | 168 | 168 | 168 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | greedy_static_B1000 | 124 | 124 | 124 | 124 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | greedy_static_B10000 | 137 | 137 | 137 | 137 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | greedy_static_B2500 | 130 | 130 | 130 | 130 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | greedy_static_B5000 | 135 | 135 | 135 | 135 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | linucb_cost_only_B1000 | 32 | 32 | 32 | 32 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | linucb_cost_only_B10000 | 253 | 253 | 252 | 252 | ok | ok | 0,9960 |
| pilot P7 | t01-s2 | linucb_cost_only_B2500 | 58 | 58 | 56 | 56 | ok | ok | 0,9655 |
| pilot P7 | t01-s2 | linucb_cost_only_B5000 | 66 | 66 | 65 | 65 | ok | ok | 0,9848 |
| pilot P7 | t01-s2 | oracle_fixed_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | oracle_fixed_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | oracle_fixed_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | oracle_fixed_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | passive_only | 7 | 7 | 7 | 7 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | random_fill_B1000 | 198 | 198 | 198 | 198 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | random_fill_B10000 | 64 | 64 | 63 | 63 | ok | ok | 0,9844 |
| pilot P7 | t01-s2 | random_fill_B2500 | 115 | 115 | 115 | 115 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | random_fill_B5000 | 244 | 244 | 242 | 242 | ok | ok | 0,9918 |
| pilot P7 | t01-s2 | ucb_B1000 | 101 | 101 | 101 | 101 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | ucb_B10000 | 80 | 80 | 80 | 80 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | ucb_B2500 | 89 | 89 | 89 | 89 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | ucb_B5000 | 106 | 106 | 106 | 106 | ok | ok | 1,0000 |
| pilot P7 | t01-s2 | workflow_reproduced | 59 | 59 | 59 | 59 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | best_fixed_dev | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | best_fixed_dev_fill_B1000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | best_fixed_dev_fill_B10000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | best_fixed_dev_fill_B2500 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | best_fixed_dev_fill_B5000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | dp_privileged_B1000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | dp_privileged_B10000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | dp_privileged_B2500 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | dp_privileged_B5000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | eps_greedy_B1000 | 135 | 135 | 135 | 135 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | eps_greedy_B10000 | 348 | 348 | 348 | 348 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | eps_greedy_B2500 | 147 | 147 | 147 | 147 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | eps_greedy_B5000 | 217 | 217 | 217 | 217 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | fixed_all | 349 | 349 | 349 | 349 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | greedy_static_B1000 | 321 | 321 | 321 | 321 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | greedy_static_B10000 | 2336 | 2336 | 2336 | 2336 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | greedy_static_B2500 | 329 | 329 | 329 | 329 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | greedy_static_B5000 | 321 | 321 | 321 | 321 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | linucb_cost_only_B1000 | 64 | 64 | 64 | 64 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | linucb_cost_only_B10000 | 159 | 159 | 159 | 159 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | linucb_cost_only_B2500 | 56 | 56 | 55 | 55 | ok | ok | 0,9821 |
| pilot P7 | t02-s1 | linucb_cost_only_B5000 | 60 | 60 | 60 | 60 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | oracle_fixed_B1000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | oracle_fixed_B10000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | oracle_fixed_B2500 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | oracle_fixed_B5000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | passive_only | 6 | 6 | 6 | 6 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | random_fill_B1000 | 151 | 151 | 151 | 151 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | random_fill_B10000 | 1280 | 1280 | 1279 | 1279 | ok | ok | 0,9992 |
| pilot P7 | t02-s1 | random_fill_B2500 | 160 | 160 | 160 | 160 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | random_fill_B5000 | 103 | 103 | 102 | 102 | ok | ok | 0,9903 |
| pilot P7 | t02-s1 | ucb_B1000 | 85 | 85 | 85 | 85 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | ucb_B10000 | 189 | 189 | 189 | 189 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | ucb_B2500 | 175 | 175 | 175 | 175 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | ucb_B5000 | 85 | 85 | 85 | 85 | ok | ok | 1,0000 |
| pilot P7 | t02-s1 | workflow_reproduced | 227 | 227 | 227 | 227 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | best_fixed_dev | 2800 | 2800 | 2799 | 2799 | ok | ok | 0,9996 |
| pilot P7 | t03-s1 | best_fixed_dev_fill_B1000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | best_fixed_dev_fill_B10000 | 2800 | 2800 | 2799 | 2799 | ok | ok | 0,9996 |
| pilot P7 | t03-s1 | best_fixed_dev_fill_B2500 | 275 | 275 | 274 | 274 | ok | ok | 0,9964 |
| pilot P7 | t03-s1 | best_fixed_dev_fill_B5000 | 799 | 799 | 798 | 798 | ok | ok | 0,9987 |
| pilot P7 | t03-s1 | dp_privileged_B1000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | dp_privileged_B10000 | 13 | 13 | 13 | 13 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | dp_privileged_B2500 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | dp_privileged_B5000 | 13 | 13 | 13 | 13 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | eps_greedy_B1000 | 125 | 125 | 125 | 125 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | eps_greedy_B10000 | 4767 | 4767 | 4767 | 4767 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | eps_greedy_B2500 | 175 | 175 | 175 | 175 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | eps_greedy_B5000 | 858 | 858 | 858 | 858 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | fixed_all | 182 | 182 | 182 | 182 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | greedy_static_B1000 | 146 | 146 | 146 | 146 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | greedy_static_B10000 | 573 | 573 | 573 | 573 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | greedy_static_B2500 | 766 | 766 | 765 | 765 | ok | ok | 0,9987 |
| pilot P7 | t03-s1 | greedy_static_B5000 | 190 | 190 | 190 | 190 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | linucb_cost_only_B1000 | 25 | 25 | 25 | 25 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | linucb_cost_only_B10000 | 4747 | 4747 | 4747 | 4747 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | linucb_cost_only_B2500 | 373 | 373 | 371 | 371 | ok | ok | 0,9946 |
| pilot P7 | t03-s1 | linucb_cost_only_B5000 | 836 | 836 | 836 | 836 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | oracle_fixed_B1000 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | oracle_fixed_B10000 | 13 | 13 | 13 | 13 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | oracle_fixed_B2500 | 10 | 10 | 10 | 10 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | oracle_fixed_B5000 | 13 | 13 | 13 | 13 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | passive_only | 5 | 5 | 5 | 5 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | random_fill_B1000 | 105 | 105 | 105 | 105 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | random_fill_B10000 | 151 | 151 | 150 | 150 | ok | ok | 0,9934 |
| pilot P7 | t03-s1 | random_fill_B2500 | 59 | 59 | 58 | 58 | ok | ok | 0,9831 |
| pilot P7 | t03-s1 | random_fill_B5000 | 94 | 94 | 94 | 94 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | ucb_B1000 | 106 | 106 | 106 | 106 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | ucb_B10000 | 4755 | 4755 | 4755 | 4755 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | ucb_B2500 | 85 | 85 | 85 | 85 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | ucb_B5000 | 856 | 856 | 856 | 856 | ok | ok | 1,0000 |
| pilot P7 | t03-s1 | workflow_reproduced | 41 | 41 | 41 | 41 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | eps_greedy_B1000 | 231 | 231 | 231 | 231 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | eps_greedy_B10000 | 315 | 315 | 315 | 315 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | eps_greedy_B2500 | 162 | 162 | 162 | 162 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | eps_greedy_B5000 | 257 | 257 | 257 | 257 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | greedy_static_B1000 | 357 | 357 | 357 | 357 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | greedy_static_B10000 | 1491 | 1491 | 1491 | 1491 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | greedy_static_B2500 | 382 | 382 | 382 | 382 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | greedy_static_B5000 | 387 | 387 | 387 | 387 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | linucb_cost_only_B1000 | 11 | 11 | 11 | 11 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | linucb_cost_only_B10000 | 320 | 320 | 320 | 320 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | linucb_cost_only_B2500 | 109 | 109 | 108 | 108 | ok | ok | 0,9908 |
| pilot P7 | t04-s1 | linucb_cost_only_B5000 | 128 | 128 | 128 | 128 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | oracle_fixed_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | oracle_fixed_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | oracle_fixed_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | oracle_fixed_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | random_fill_B1000 | 204 | 204 | 204 | 204 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | random_fill_B10000 | 4456 | 4456 | 4456 | 4456 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | random_fill_B2500 | 161 | 161 | 160 | 160 | ok | ok | 0,9938 |
| pilot P7 | t04-s1 | random_fill_B5000 | 146 | 146 | 145 | 145 | ok | ok | 0,9932 |
| pilot P7 | t04-s1 | ucb_B1000 | 159 | 159 | 159 | 159 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | ucb_B10000 | 321 | 321 | 321 | 321 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | ucb_B2500 | 151 | 151 | 151 | 151 | ok | ok | 1,0000 |
| pilot P7 | t04-s1 | ucb_B5000 | 208 | 208 | 208 | 208 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | best_fixed_dev | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | best_fixed_dev_fill_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | best_fixed_dev_fill_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | best_fixed_dev_fill_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | best_fixed_dev_fill_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | dp_privileged_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | dp_privileged_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | dp_privileged_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | dp_privileged_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | eps_greedy_B1000 | 129 | 129 | 129 | 129 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | eps_greedy_B10000 | 691 | 691 | 691 | 691 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | eps_greedy_B2500 | 228 | 228 | 228 | 228 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | eps_greedy_B5000 | 258 | 258 | 258 | 258 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | fixed_all | 948 | 948 | 948 | 948 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | greedy_static_B1000 | 323 | 323 | 323 | 323 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | greedy_static_B10000 | 309 | 309 | 309 | 309 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | greedy_static_B2500 | 272 | 272 | 272 | 272 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | greedy_static_B5000 | 223 | 223 | 223 | 223 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | linucb_cost_only_B1000 | 71 | 71 | 71 | 71 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | linucb_cost_only_B10000 | 223 | 223 | 223 | 223 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | linucb_cost_only_B2500 | 78 | 78 | 77 | 77 | ok | ok | 0,9872 |
| pilot P7 | t04-s2 | linucb_cost_only_B5000 | 78 | 78 | 78 | 78 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | oracle_fixed_B1000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | oracle_fixed_B10000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | oracle_fixed_B2500 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | oracle_fixed_B5000 | 12 | 12 | 12 | 12 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | passive_only | 7 | 7 | 7 | 7 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | random_fill_B1000 | 270 | 270 | 270 | 270 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | random_fill_B10000 | 292 | 292 | 292 | 292 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | random_fill_B2500 | 227 | 227 | 226 | 226 | ok | ok | 0,9956 |
| pilot P7 | t04-s2 | random_fill_B5000 | 175 | 175 | 175 | 175 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | ucb_B1000 | 147 | 147 | 147 | 147 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | ucb_B10000 | 219 | 219 | 219 | 219 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | ucb_B2500 | 132 | 132 | 132 | 132 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | ucb_B5000 | 209 | 209 | 209 | 209 | ok | ok | 1,0000 |
| pilot P7 | t04-s2 | workflow_reproduced | 433 | 433 | 433 | 433 | ok | ok | 1,0000 |

## Ví dụ fact không đạt (tối đa 5/run)

- `{'fact': 'ip|10.10.0.68', 'step': 4, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 3, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 24, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 4, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.208', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.237', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.208', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.237', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.208', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.237', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.208', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.237', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 35, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.208', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.237', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.208', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.237', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.68', 'step': 24, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.196', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.52', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.196', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.52', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.196', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.52', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.77', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.90', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.67', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.165', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.67', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.67', 'step': 1, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.67', 'step': 4, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
- `{'fact': 'ip|10.10.0.165', 'step': 0, 'action': 'ip_sweep', 'E1': True, 'E2': False, 'E3': False, 'closure': True}`
