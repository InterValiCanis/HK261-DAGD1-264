# supp32m: chạy lại 200 lượt pilot thiếu số đo chi phí (`_r3`, `--measure`)

**Bổ sung sau pilot.** 8 chính sách lấp đầy × B = 2500/5000/10000 × 8 biến thể dev, cộng `passive_only` × 8. Mã `9f651de`, thư viện 6f995179 như pilot.

## KPI Chi phí: độ đủ từng trường

**200/200 lượt = 100,0 % đủ mọi trường → ĐẠT** (ngưỡng 95 %, cắt xuống một chữ số).

| Trường | Có | Áp dụng | % |
|---|---:|---:|---:|
| CPU công cụ | 200 | 200 | 100,0 |
| RAM công cụ | 200 | 200 | 100,0 |
| Nhật ký CRS (biến thể có WAF) | 100 | 100 | 100,0 |
| Byte gửi/nhận (Zeek) | 200 | 200 | 100,0 |
| Mã lỗi/chặn (log proxy) | 200 | 200 | 100,0 |

Lượt thiếu: không có.

## So với pilot

Trùng tuyệt đối (chuỗi hành động, chi phí, số lần gọi, recall, fact): **185/200**.

| Lượt | Máy | Khác ở | Macro pilot → lại | Chi phí pilot → lại |
|---|---|---|---:|---:|
| t01-s2/greedy_static_B2500 | azure3 | spent, n_invocations, recall_main, recall_relaxed, C_lib_actual, attacker_facts, tập fact, policy_log_seq | 0,7100 → 0,7100 | 2451 → 2454 |
| t02-s2/eps_greedy_B10000 | azure2 | attacker_facts, tập fact | 0,8195 → 0,8195 | 9802 → 9802 |
| t02-s2/eps_greedy_B2500 | azure2 | attacker_facts, tập fact | 0,8195 → 0,8195 | 2457 → 2457 |
| t02-s2/greedy_static_B10000 | azure2 | attacker_facts, tập fact | 0,8433 → 0,8433 | 9969 → 9969 |
| t02-s2/greedy_static_B5000 | azure2 | attacker_facts, tập fact | 0,8505 → 0,8505 | 4919 → 4919 |
| t02-s2/random_fill_B5000 | azure2 | attacker_facts, tập fact | 0,8634 → 0,8634 | 4947 → 4947 |
| t03-s1/greedy_static_B10000 | azure | spent, C_lib_actual, policy_log_seq | 0,7134 → 0,7134 | 9934 → 9935 |
| t03-s2/eps_greedy_B10000 | azure3 | spent, C_lib_actual, policy_log_seq | 0,7841 → 0,7841 | 9789 → 9790 |
| t03-s2/eps_greedy_B5000 | azure3 | spent, C_lib_actual, policy_log_seq | 0,6717 → 0,6717 | 4909 → 4907 |
| t03-s2/greedy_static_B10000 | azure3 | n_invocations, recall_main, recall_relaxed, attacker_facts, tập fact, policy_log_seq | 0,6934 → 0,6944 | 9965 → 9965 |
| t03-s2/greedy_static_B2500 | azure3 | spent, C_lib_actual, policy_log_seq | 0,6944 → 0,6944 | 2404 → 2405 |
| t03-s2/greedy_static_B5000 | azure3 | policy_log_seq | 0,6944 → 0,6944 | 4847 → 4847 |
| t03-s2/linucb_cost_only_B10000 | azure3 | spent, n_invocations, recall_main, recall_relaxed, C_lib_actual, attacker_facts, tập fact, policy_log_seq | 0,5623 → 0,5623 | 9899 → 9914 |
| t03-s2/linucb_cost_only_B5000 | azure3 | spent, n_invocations, recall_main, recall_relaxed, C_lib_actual, attacker_facts, tập fact, policy_log_seq | 0,5623 → 0,5613 | 4933 → 4915 |
| t03-s2/random_fill_B10000 | azure3 | spent, C_lib_actual, policy_log_seq | 0,6507 → 0,6507 | 9843 → 9855 |

Nguồn lệch (xem từng bước trong `policy_log.jsonl`, xem dữ liệu rồi mới phân loại):

- **t02-s2, 5 lượt:** chỉ khác id tự tăng của WordPress (`/wp-json/wp/v2/navigation/<id>/*`); nguồn số 4 đã khai.
- **t03 (429 của Caddy), 9 lượt:** 34 bước tốn chi phí khác pilot, cả 34 có số quan sát bằng nhau, chỉ khác số lần gửi lại sau 429. Ở 3 lượt (greedy_static B10000, linucb_cost_only B5000 và B10000 ở t03-s2) ngân sách còn lại của pilot thiếu vài đơn vị so với trần của hành động kế (275, 272 so với 280; 3210 so với 3248) nên bị từ chối, còn lượt lại đủ (334, 280, 3249) nên được chạy; chuỗi hành động và fact khác theo từ đó.
- **t01-s2 greedy_static B2500, 1 lượt:** trang `/ftp/quarantine` bị cắt của Juice Shop (nguồn số 2 đã khai) cho `crawl_deep` 24 thay vì 17 đơn vị, kéo theo phần sau.

## Số đo chi phí, trung vị trên 8 biến thể

Cả ba máy cùng loại (Intel 8272CL, 4 vCPU), nên gộp thời gian, CPU, RAM được.

| Chính sách | B | Thời gian (s) | CPU TB (%) | RAM đỉnh (MiB) | Gửi (MB) | Nhận (MB) | Suricata | CRS ghi / chặn | 403 | 429 | 5xx |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| greedy_static | 2500 | 455 | 15,8 | 23 | 1,48 | 23,15 | 3 685 | 232 / 12 | 8 | 0 | 2 |
| greedy_static | 5000 | 430 | 18,6 | 21 | 1,67 | 31,40 | 5 904 | 222 / 30 | 18 | 0 | 3 |
| greedy_static | 10000 | 704 | 14,2 | 39 | 5,80 | 72,86 | 13 582 | 402 / 126 | 132 | 0 | 98 |
| ucb | 2500 | 183 | 30,1 | 18 | 0,30 | 11,57 | 744 | 10 / 0 | 9 | 0 | 0 |
| ucb | 5000 | 265 | 23,4 | 17 | 0,51 | 9,92 | 897 | 0 / 0 | 0 | 0 | 0 |
| ucb | 10000 | 652 | 11,2 | 21 | 1,38 | 25,56 | 3 080 | 0 / 0 | 1 | 0 | 0 |
| linucb_cost_only | 2500 | 406 | 9,7 | 18 | 0,35 | 12,07 | 654 | 0 / 0 | 0 | 0 | 0 |
| linucb_cost_only | 5000 | 486 | 9,6 | 17 | 0,50 | 8,68 | 1 802 | 0 / 0 | 0 | 0 | 0 |
| linucb_cost_only | 10000 | 680 | 9,2 | 22 | 1,49 | 27,46 | 5 740 | 0 / 0 | 2 | 0 | 0 |
| random_fill | 2500 | 414 | 12,4 | 19 | 0,68 | 23,90 | 438 | 36 / 0 | 0 | 0 | 0 |
| random_fill | 5000 | 499 | 10,9 | 19 | 0,82 | 33,60 | 1 668 | 8 / 0 | 0 | 0 | 0 |
| random_fill | 10000 | 827 | 10,0 | 34 | 2,75 | 49,54 | 1 676 | 54 / 9 | 9 | 0 | 1 |
| eps_greedy | 2500 | 189 | 29,9 | 19 | 0,51 | 10,59 | 862 | 38 / 0 | 3 | 0 | 2 |
| eps_greedy | 5000 | 287 | 24,6 | 18 | 0,60 | 16,22 | 742 | 0 / 0 | 4 | 0 | 0 |
| eps_greedy | 10000 | 730 | 13,1 | 24 | 1,78 | 33,59 | 3 366 | 38 / 2 | 14 | 0 | 1 |
| best_fixed_dev_fill | 2500 | 258 | 1,8 | 13 | 0,00 | 0,01 | 3 | 0 / 0 | 0 | 0 | 0 |
| best_fixed_dev_fill | 5000 | 310 | 2,4 | 14 | 0,07 | 0,24 | 6 | 0 / 0 | 0 | 0 | 0 |
| best_fixed_dev_fill | 10000 | 310 | 2,5 | 14 | 0,07 | 0,24 | 6 | 0 / 0 | 0 | 0 | 0 |
| oracle_fixed | 2500 | 6 | 27,7 | 7 | 0,00 | 0,01 | 3 | 0 / 0 | 0 | 0 | 0 |
| oracle_fixed | 5000 | 7 | 27,5 | 10 | 0,01 | 0,06 | 4 | 0 / 0 | 0 | 0 | 0 |
| oracle_fixed | 10000 | 7 | 29,7 | 10 | 0,01 | 0,06 | 4 | 0 / 0 | 0 | 0 | 0 |
| dp_privileged | 2500 | 6 | 34,8 | 6 | 0,00 | 0,01 | 3 | 0 / 0 | 0 | 0 | 0 |
| dp_privileged | 5000 | 6 | 30,1 | 7 | 0,00 | 0,01 | 3 | 0 / 0 | 0 | 0 | 0 |
| dp_privileged | 10000 | 7 | 27,9 | 10 | 0,01 | 0,06 | 4 | 0 / 0 | 0 | 0 | 0 |
| passive_only | — | 2 | 55,8 | 4 | 0,00 | 0,00 | 0 | 0 / 0 | 0 | 0 | 0 |
