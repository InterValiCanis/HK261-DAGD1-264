# Cận trên có điều kiện U*(B) — Mệnh đề 2 (TASK 30b)

Nguồn: log vòng 2 (lib_log.jsonl, observed_facts theo lần gọi), GT v3 chấm được (gt_v3_final + routing + neutral như 21d), bộ khớp chung score.match. Giải: ILP chính xác (HiGHS, mip_rel_gap = 0) cho bài toán phủ có ràng buộc ngân sách, bỏ ràng buộc DAG (cận chỉ lỏng hơn); kèm nới lỏng LP. Giá trị U* là cận trên hợp lệ (dual bound MILP; = tối ưu khi khoảng cách = 0). U*(∞) = macro của hợp mọi lần gọi = độ phủ thư viện vòng 2.

**Điều kiện:** chỉ là cận trên dưới A1–A3. A1 bị vi phạm đã biết (dưới đây); A2 không kiểm được trực tiếp. Không dùng làm bằng chứng hiệu quả phương pháp.

| biến thể | nguồn log | U*(1000) | U*(2500) | U*(5000) | U*(10000) | U*(∞) | khoảng cách MILP max |
|---|---|---|---|---|---|---|---|
| t01-s1 | vòng 2 gốc | 0,7505 | 0,8059 | 0,8640 | 0,8741 | 0,8867 | 0.0 |
| t01-s2 | vòng 2 gốc | 0,7727 | 0,7727 | 0,8021 | 0,8054 | 0,8120 | 0.0 |
| t02-s1 | vòng 2 gốc | 0,6943 | 0,6943 | 0,6943 | 0,6967 | 0,7003 | 0.0 |
| t02-s2 | vòng 2 gốc | 0,8957 | 0,8972 | 0,8986 | 0,9015 | 0,9058 | 0.0 |
| t03-s1 | vòng 2 gốc | 0,6117 | 0,7149 | 0,7149 | 0,7193 | 0,7223 | 0.0 |
| t03-s1 | vòng 2 chạy lại AIMD | 0,6653 | 0,7670 | 0,8003 | 0,8122 | 0,8167 | 0.0 |
| t03-s2 | vòng 2 gốc | 0,6978 | 0,6978 | 0,7821 | 0,7841 | 0,7861 | 0.0 |
| t03-s2 | vòng 2 chạy lại AIMD | 0,8143 | 0,8424 | 0,9267 | 0,9297 | 0,9317 | 0.0 |
| t04-s1 | vòng 2 gốc | 0,8075 | 0,8123 | 0,8261 | 0,8290 | 0,8328 | 0.0 |
| t04-s2 | vòng 2 gốc | 0,8087 | 0,8138 | 0,8355 | 0,8398 | 0,8467 | 0.0 |

## So với V_B(oracle_fixed), V_B(best_fixed_dev) (từ 30a)

_Chưa có: pilot P7 chưa chấm xong (30a). Cột V_B và tỉ số sẽ điền khi chạy lại script với --pilot._

| biến thể | B | U* | V_B(oracle_fixed) | V_B(best_fixed_dev) | Δ* = U* − V(bfd) | U*/V(bfd) | V(of)/U* | V(bfd)/U* |
|---|---|---|---|---|---|---|---|---|
| t01-s1 | 1000 | 0,7505 | NA | NA | NA | NA | NA | NA |
| t01-s1 | 2500 | 0,8059 | NA | NA | NA | NA | NA | NA |
| t01-s1 | 5000 | 0,8640 | NA | NA | NA | NA | NA | NA |
| t01-s1 | 10000 | 0,8741 | NA | NA | NA | NA | NA | NA |
| t01-s2 | 1000 | 0,7727 | NA | NA | NA | NA | NA | NA |
| t01-s2 | 2500 | 0,7727 | NA | NA | NA | NA | NA | NA |
| t01-s2 | 5000 | 0,8021 | NA | NA | NA | NA | NA | NA |
| t01-s2 | 10000 | 0,8054 | NA | NA | NA | NA | NA | NA |
| t02-s1 | 1000 | 0,6943 | NA | NA | NA | NA | NA | NA |
| t02-s1 | 2500 | 0,6943 | NA | NA | NA | NA | NA | NA |
| t02-s1 | 5000 | 0,6943 | NA | NA | NA | NA | NA | NA |
| t02-s1 | 10000 | 0,6967 | NA | NA | NA | NA | NA | NA |
| t02-s2 | 1000 | 0,8957 | NA | NA | NA | NA | NA | NA |
| t02-s2 | 2500 | 0,8972 | NA | NA | NA | NA | NA | NA |
| t02-s2 | 5000 | 0,8986 | NA | NA | NA | NA | NA | NA |
| t02-s2 | 10000 | 0,9015 | NA | NA | NA | NA | NA | NA |
| t03-s1 | 1000 | 0,6653 | NA | NA | NA | NA | NA | NA |
| t03-s1 | 2500 | 0,7670 | NA | NA | NA | NA | NA | NA |
| t03-s1 | 5000 | 0,8003 | NA | NA | NA | NA | NA | NA |
| t03-s1 | 10000 | 0,8122 | NA | NA | NA | NA | NA | NA |
| t03-s2 | 1000 | 0,8143 | NA | NA | NA | NA | NA | NA |
| t03-s2 | 2500 | 0,8424 | NA | NA | NA | NA | NA | NA |
| t03-s2 | 5000 | 0,9267 | NA | NA | NA | NA | NA | NA |
| t03-s2 | 10000 | 0,9297 | NA | NA | NA | NA | NA | NA |
| t04-s1 | 1000 | 0,8075 | NA | NA | NA | NA | NA | NA |
| t04-s1 | 2500 | 0,8123 | NA | NA | NA | NA | NA | NA |
| t04-s1 | 5000 | 0,8261 | NA | NA | NA | NA | NA | NA |
| t04-s1 | 10000 | 0,8290 | NA | NA | NA | NA | NA | NA |
| t04-s2 | 1000 | 0,8087 | NA | NA | NA | NA | NA | NA |
| t04-s2 | 2500 | 0,8138 | NA | NA | NA | NA | NA | NA |
| t04-s2 | 5000 | 0,8355 | NA | NA | NA | NA | NA | NA |
| t04-s2 | 10000 | 0,8398 | NA | NA | NA | NA | NA | NA |

## Kiểm hợp phủ theo lần gọi = phủ run đầy đủ

| biến thể | nguồn | lần gọi ok | mục hợp | mục run | thiếu | thừa | macro run | macro hợp |
|---|---|---|---|---|---|---|---|---|
| t01-s1 | vòng 2 gốc | 146 | 64 | 64 | 0 | 0 | 0,8867 | 0,8867 |
| t01-s2 | vòng 2 gốc | 247 | 77 | 77 | 0 | 0 | 0,8120 | 0,8120 |
| t02-s1 | vòng 2 gốc | 188 | 86 | 86 | 0 | 0 | 0,7003 | 0,7003 |
| t02-s2 | vòng 2 gốc | 235 | 95 | 95 | 0 | 0 | 0,9058 | 0,9058 |
| t03-s1 | vòng 2 gốc | 215 | 37 | 37 | 0 | 0 | 0,7223 | 0,7223 |
| t03-s1 | vòng 2 chạy lại AIMD | 218 | 79 | 79 | 0 | 0 | 0,8167 | 0,8167 |
| t03-s2 | vòng 2 gốc | 155 | 58 | 58 | 0 | 0 | 0,7861 | 0,7861 |
| t03-s2 | vòng 2 chạy lại AIMD | 156 | 121 | 121 | 0 | 0 | 0,9317 | 0,9317 |
| t04-s1 | vòng 2 gốc | 420 | 92 | 92 | 0 | 0 | 0,8328 | 0,8328 |
| t04-s2 | vòng 2 gốc | 388 | 141 | 141 | 0 | 0 | 0,8467 | 0,8467 |

## Vi phạm A1 đã biết

- **trunc**: Phản hồi bị cắt cụt (listing Juice Shop; sửa bằng short-body retry, vẫn là nguồn bất định được miễn ở hiệu chuẩn: juice_truncated_listing) — Φ(e) phụ thuộc lần chạy.
- **nuclei_parallel**: Nuclei chạy song song payload; thứ tự/thời điểm phản hồi khác nhau giữa các lần — Φ(e) và c(e) có thể khác.
- **rate_429**: Giới hạn tốc độ phía phòng thủ (t03: 60/120/300 req/phút/client) -> 429 phụ thuộc lịch sử request; AIMD theo origin (TASK 28) mang tốc độ qua các hành động — Φ(e) và c(e) phụ thuộc thứ tự thực thi (vi phạm A1 nặng nhất; t03 gốc 27 740 / 44 454 lần 429).
- **lazy_chunks**: Chunk JS tải lười: đường dẫn chỉ lộ khi chunk được lấy ở lần gọi js trước đó — tập lần gọi khả dụng phụ thuộc thứ tự (A2), Φ của js_link_extract phụ thuộc phiên.
- **retry_cost**: Thử lại (short-body, 429 Retry-After) làm c(e) thực khác giữa các lần gọi giống nhau — c(e) không tất định.

## Phương pháp giải

ILP chính xác (scipy.optimize.milp / HiGHS, mip_rel_gap=0, time_limit 600 s/bài); biến x_e nhị phân cho lần gọi có phủ ≥1 mục GT và c(e) ≤ B, biến y_i liên tục ∈ [0,1] cho mục GT; LP relaxation báo kèm. Lần gọi có decision ≠ ok bị bỏ (không sinh fact). c(e) = actual + env_retry_cost.

