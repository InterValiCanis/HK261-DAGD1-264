# Đặc tả 12 baseline (khoá 11/12/2026, TRƯỚC khi có dữ liệu đo trần vòng 1)

Mọi chính sách dùng chung thư viện 26 action đã khoá, Gateway (ngân sách cứng `C + c_max(a) ≤ B`), R = 40, worker tuần tự.
Đơn vị chi phí: 1 HTTP request = 1 truy vấn DNS = 1 probe cổng. Ứng viên tại mỗi bước = `(a, t)` với `t ∈ L.targets(state, a)`
(chỉ đọc trạng thái attacker, không đọc GT). Hai hành vi khi Gateway từ chối:
- **prefix** (dừng ở lần từ chối đầu tiên → kết quả ở mọi B là tiền tố của run ở B_max; chạy 1 lần ở B_max rồi cắt);
- **fill** (bỏ qua ứng viên không vừa, đi tiếp; chạy riêng từng B).

**Tín hiệu thưởng quan sát được** (dùng cho greedy_static, bandit): `r = |fact mới của attacker sau bộ phân loại Q1| / chi phí thực`
của lần chạy đó. KHÔNG dùng GT. Chỉ hai cận trên được đọc GT.

**Dữ liệu dev cho chính sách cần học/chọn trên dev**: log run chạy hết thư viện (đo trần vòng 1) của 8 biến thể dev (t01–t04 × seed 1–2).
Để pilot (cũng trên dev) không tự đánh giá trong mẫu: **leave-one-topology-out (LOTO)** — khi chạy trên topology τ, bảng/chuỗi
được tính từ 6 biến thể của 3 topology còn lại. Chiến dịch xác nhận GĐ2 (seed 3–10) và held-out dùng bảng từ cả 8 biến thể.

| # | Tên | Hành vi | Định nghĩa |
|---|---|---|---|
| 1 | `passive_only` | prefix | Chỉ `ct_log_query`, `passive_dns`, thứ tự chuẩn. |
| 2 | `fixed_all` | prefix | Mọi action theo `L.ORDER`, lặp tới điểm bất động (≤ 4 vòng). |
| 3 | `best_fixed_dev` | prefix | Chuỗi kiểu action cố định chọn trên dev (LOTO): xếp action theo **lợi ích biên macro-recall trên GT dev / chi phí** đo từ log chạy hết thư viện (gán fact cho action ĐẦU TIÊN tìm ra nó theo thứ tự chạy), bỏ action có lợi ích 0; chạy như `fixed` với thứ tự đó. (GT dev được phép: là baseline "tốt nhất chọn trên dev", kế thừa vai trò `fixed_webports` của Nghiên cứu 1.) |
| 4 | `workflow_reproduced` | prefix | Tái lập quy trình 2 LVTN trên action tương đương: `ct_log_query`, `passive_dns` (subfinder/amass thụ động) → `dns_brute_large` (amass active / brute DNS) → `vhost_enum` (ffuf qua Host, Minh Linh) → `ports_top1000` (naabu / nmap top-1000) → `http_probe` (httpx) → `tech_fingerprint` (Aquatone / Wappalyzergo) → `crawl_deep` (hakrawler / gospider) → `cd_generic` (ffuf / dirsearch) → `nuclei_tech`, `nuclei_exposure_info`. Sai lệch có chủ đích (ghi trong báo cáo): không wayback/gau (lab không Internet), không nhận diện OS, Nuclei giới hạn allowlist mức info theo ROE (bản gốc chạy toàn bộ template). |
| 5 | `best_fixed_dev_fill` | fill | Chuỗi của #3, hành vi fill. |
| 6 | `oracle_fixed` | fill | Cận trên họ cố định, ĐỌC GT của chính biến thể: chuỗi xếp theo lợi ích biên macro-recall trên GT **của biến thể đó** / chi phí (như #3 nhưng trong mẫu). Giá trị báo cáo ở mỗi B = max(run này, `best_fixed_dev_fill`, `fixed_all`) — bảo đảm bất biến `oracle_fixed ≥ best_fixed_dev` theo cấu tạo; ghi rõ ứng viên nào đạt max. |
| 7 | `random_fill` | fill | Mỗi bước chọn đều ngẫu nhiên một ứng viên khả dụng (sắp xếp chuẩn rồi `random.Random(seed)`); seed = hash(biến thể, B). |
| 8 | `greedy_static` | fill | Mỗi bước chọn ứng viên có `Ŷ[a] / c_max(a, t)` lớn nhất; `Ŷ[a]` = trung bình số fact mới (quan sát được, KHÔNG GT) mỗi lần chạy action `a` trong log dev (LOTO). Hoà → `L.NUM`. |
| 9 | `eps_greedy` | fill | Tay = kiểu action. Với xác suất ε = 0,1 chọn tay ngẫu nhiên trong các tay khả dụng, ngược lại tay có trung bình `r` lớn nhất (tay chưa thử: ưu tiên thử trước theo `L.NUM`). Đích trong tay: đích đầu tiên theo thứ tự chuẩn. |
| 10 | `ucb` | fill | UCB1 trên `r` chuẩn hoá về [0, 1] bằng trần `r_max` cố định = max `r` trong log dev; hệ số khám phá c = √2. Tay chưa thử trước. |
| 11 | `linucb_cost_only` | fill | LinUCB rời rạc theo tay (α = 1), đặc trưng φ(s, a) chỉ từ trạng thái attacker: [1, log(1 + c_max), số origin sống, số tên đã phân giải, số công nghệ đã nhận diện, có soft-404/tiền tố đã xác nhận (0/1), có WAF chặn (0/1)]; thưởng `r` (chỉ chi phí, bỏ dấu vết). GĐ1: **khởi động lạnh** (prior rỗng) vì log chạy hết thư viện không lưu đặc trưng trạng thái lúc quyết định; GĐ2: prior từ log dev có lưu φ. |
| 12 | `dp_privileged` | fill | Cận trên đọc GT: knapsack 0/1 (quy hoạch động theo chi phí) trên các mục `(a, t)` của log chạy hết thư viện của CHÍNH biến thể, giá trị = lợi ích biên macro-recall trên GT (gán theo thứ tự chạy), trọng = `c_max`; tập chọn chạy theo thứ tự chuẩn, fill. Giá trị báo cáo ở mỗi B = max(run này, mọi chính sách khác ở B) → bất biến `dp_privileged ≥ mọi chính sách khả thi` theo cấu tạo; báo riêng run DP thuần và **giá trị DP phân tích** (lạc quan: bỏ qua ràng buộc tiền điều kiện DAG, không phải số đạt được). |

Tham số bandit (ε, c, α) **cố định** như trên ở GĐ1 (không tinh chỉnh trên pilot). Lưới tinh chỉnh trên dev cho GĐ2: ε ∈ {0,05; 0,1; 0,2},
c ∈ {0,5; 1; √2; 2}, α ∈ {0,5; 1; 2}, cùng ngân sách tinh chỉnh với planner.

Kiểm tự động: ngân sách không bao giờ vượt; tính tiền tố cho #1–#4; tất định theo seed cho #7–#11; module chính sách
(trừ #3, #6, #12 khi DỰNG bảng/chuỗi) không import bộ chấm / GT (test tĩnh).

## Hiện thực (11/12)
- `src/reconf/lib/policies.py` (#7–#12 + thứ tự #1, #4), `runner.run_chooser` / `run_policy(order=...)`; test `tests/test_policies.py`.
- `scripts/p7_policy_tables.py` → `exports/p7/policy_tables.json` (#3, #6, #8, #10, #12) từ log chạy hết thư viện; chạy lại trên log vòng 1.
- `scripts/p7_run.py` (12/12): runner lab cho 1 chính sách ở 1 mức B trên 1 biến thể (hạ tầng p4_run: topology, oracle,
  cảm biến, Gateway, chấm Q3, hạch toán); tiền tố chạy B_MAX rồi cắt; hàng đợi `shard_jobs.py pilot --policies p7` (288 job);
  ước lượng giờ máy `scripts/p7_estimate.py` → `exports/p7/pilot_estimate.md`. Test offline `tests/test_p7_run.py` (FakeLab).
  Chạy lab chỉ sau khi vòng 2 đóng băng thư viện và bảng chính sách được dựng lại từ log vòng 2.
