# TASK 36(h) — ước lượng giờ máy W1

> phân tích sau phản biện (đã xem dữ liệu) — TASK 36(h)

W1 = 40 biến thể × 36 run = 1440 run (cùng cấu trúc 36 run/biến thể như pilot 288 run).

## Thời gian thật của pilot

| máy | run | tổng thời gian run (h) | wall (h) | hệ số |
|---|---|---|---|---|
| may-nha | 120 | 20.56 | 23.79 | 1.157 |
| azure | 168 | 23.99 | 24.01 | 1.001 |

Giờ/biến thể: t01-s1 3.84, t01-s2 3.77, t02-s1 7.17, t02-s2 5.4, t03-s1 5.75, t03-s2 10.3, t04-s1 4.15, t04-s2 4.17 (trung bình 5.57; t03 8.03; khác 4.75).

| topology | run | trung bình (phút) | p90 | max |
|---|---|---|---|---|
| t01 | 72 | 6.3 | 13.2 | 14.2 |
| t02 | 72 | 10.5 | 24.4 | 34.2 |
| t03 | 72 | 13.4 | 24.8 | 129.2 |
| t04 | 72 | 6.9 | 13.9 | 16.6 |

Run chậm nhất: t03-s2 greedy_static B=10000 129.2 phút; t03-s2 linucb_cost_only B=10000 81.4 phút; t03-s2 random_fill B=10000 70.8 phút; t03-s1 greedy_static B=10000 51.7 phút; t03-s2 greedy_static B=5000 48.1 phút; t03-s2 greedy_static B=2500 40.4 phút

## Kịch bản

| kịch bản | giờ run | giờ máy (× hệ số) | wall 3 máy (h / ngày) | wall 4 máy (h / ngày) |
|---|---|---|---|---|
| co_so: 40 biến thể cùng phân bố như 8 biến thể dev (1/4 kiểu t03, có 429) | 222.7 | 257.7 | 85.9 / 3.58 | 64.4 / 2.68 |
| xau_429_1_4: 1/4 biến thể có 429 như t03-s2 (biến thể chậm nhất pilot), còn lại như trung bình biến thể không-t03 | 245.5 | 284.0 | 94.7 / 3.94 | 71.0 / 2.96 |
| rat_xau_429_1_2: 1/2 biến thể có 429 như t03-s2 | 301.0 | 348.3 | 116.1 / 4.84 | 87.1 / 3.63 |

Đối chiếu vòng khác: wt_s32b_azure2\exports\p7\runs\run_inventory.jsonl: 6 run, 1.92 h, trung vị 10.2 phút; wt_s32b_azure3\exports\p7\runs\run_inventory.jsonl: 6 run, 3.73 h, trung vị 17.3 phút; wt_s32b_azure\exports\p7\runs\run_inventory.jsonl: 12 run, 5.43 h, trung vị 17.1 phút; wt_s32cd_home: 10 run, 1.5 h, trung vị 10.5 phút

Giả định:

- một khe/máy, chạy tuần tự như pilot; thời gian run = start->end trong run_inventory
- hệ số phụ trội = wall/tổng thời gian run lớn nhất giữa 2 máy pilot (gồm nghỉ giữa run)
- không tính hiệu chuẩn, đóng gói log, sự cố VM (pilot Azure có lần VM tự tắt ở EV6)
- 32c/32d chạy --measure nên chậm hơn W1; chỉ dùng đối chiếu
