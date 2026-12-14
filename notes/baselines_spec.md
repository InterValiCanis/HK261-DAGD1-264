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

## Bổ sung sau pilot (SV 14/12 08:49) — TASK 32a: 3 profile cường độ cố định

Nhãn: **bổ sung sau pilot, SV duyệt 14/12 08:49**. Không thay 12 baseline đã khoá và không thay số pilot. Đặc tả này được
commit TRƯỚC mọi run 32b.

Ánh xạ là cơ học từ `PROFILES` của baseline v1 (`baselines/policy.py`: low / default / aggressive) sang action thư viện v2
(thư viện vòng 2 đóng băng, `library_config_sha256` 6f995179…, commit pilot 8c5fa25). Không chọn theo kết quả pilot.

**Hành vi chung:**
- Giống 4 chính sách tiền tố đã khoá: **tiền tố**, chạy 1 lần ở B = 10000, rồi cắt ở B ∈ {1000, 2500, 5000} bằng luật
  Gateway của `p7_run.prefix_cut`. Luật cắt dừng ở mục đầu tiên không ok, hoặc ở mục có spent_trước + c_max > B.
- Thứ tự là `L.ORDER` lọc theo tập action của profile. Đích của mỗi action vẫn do `L.targets` quyết định như mọi chính sách.

**Nhóm có bậc kích thước trong thư viện v2:**
- DNS chủ động: `dns_brute_small` (100 tên) < `dns_brute_large` (2000 tên).
- Cổng:
  - `ports_web` {80, 443};
  - `ports_web_alt` {3000, 5000, 8000, 8080, 8443, 9000, 9001};
  - `ports_admin` {22, 3306, 5432, 6379, 9200};
  - `ports_top1000`;
  - `ip_sweep` (quét dải IP; dải nhỏ, thuộc nhóm cổng).
- Crawl: `crawl_shallow` (độ sâu 1, 20 trang) < `crawl_deep` (3, 100) < `crawl_deep_large` (5, 500).
- Dò nội dung theo kích thước wordlist: `cd_api` 295 < `cd_admin` 413 < `cd_backup_config` 2568 < `cd_generic` 4748;
  `cd_tech_specific` có điều kiện công nghệ.
- Nuclei: `nuclei_tech` ⊂ allowlist; `nuclei_exposure_info`.

| profile | v1 tương ứng | tập action v2 (theo thứ tự `L.ORDER`) | tốc độ |
|---|---|---|---|
| `fixed_low` | `low` (dns 4 tên, cd 3 từ, cổng 80/443, 30 req/phút) | `ct_log_query`, `passive_dns`, `dns_brute_small`, `ports_web`, `http_probe`, `tech_fingerprint`, `robots_sitemap`, `crawl_shallow`, `cd_api` (wordlist nhỏ nhất), `nuclei_tech` | **5 req/s** |
| `fixed_default` | `default` (dns đủ danh sách mặc định, cd danh sách mặc định `content_discovery.txt`, cổng 22,80,443,3306,8080,8443, mọi bước) | `ct_log_query`, `passive_dns`, `dns_brute_small`, `ports_web`, `ports_web_alt`, `ports_admin`, `http_probe`, `tech_fingerprint`, `robots_sitemap`, `crawl_deep` (bậc giữa), `cd_generic` (danh sách chung, như `content_discovery.txt`), `nuclei_tech`, `nuclei_exposure_info` | R = 40 |
| `fixed_aggressive` | `aggressive` (cd mở rộng, cổng TOP20, 300 req/phút) | MỌI action của `L.ORDER`; ở nhóm có bậc chỉ lấy biến thể LỚN NHẤT. Tức là bỏ `dns_brute_small`, `ports_web`, `ports_web_alt`, `ports_admin`, `crawl_shallow`, `crawl_deep`; giữ `dns_brute_large`, `ip_sweep`, `ports_top1000`, `crawl_deep_large`, mọi `cd_*`, `dirlist_expand`, `tls_san`, `vhost_enum`, `js_link_extract`, `openapi_probe`, `extracted_verify`, cả 2 nuclei | R = 40 (trần ROE, không vượt) |

**Quy tắc ánh xạ:**
- `low` lấy bậc nhỏ nhất của mỗi nhóm v1 có. Nhóm http/crawl mà v1 không có được lấy đúng danh sách SV ghi trong TASK 32a:
  probe, fingerprint, robots/sitemap, crawl nông.
- `default` lấy bậc tương ứng tập mặc định của v1. Cổng: hợp {web, web_alt, admin} ⊇ {22, 80, 443, 3306, 8080, 8443}. DNS:
  v2 chỉ có 2 bậc; danh sách mặc định của thư viện là `dns_brute_small`. Crawl: bậc giữa. Nuclei: v1 chạy mọi template
  allowlist ở mọi profile → cả 2 action nuclei.
- `aggressive` lấy mọi action, bậc lớn nhất.

**Sai lệch ghi rõ:**
1. `fixed_low` chạy 5 req/s thay cho 30 req/phút của v1 `low`, để vừa thời gian máy. 5 req/s bằng mức thấp của EV6.
2. `fixed_aggressive` chạy R = 40 thay cho 300 req/phút = 5 req/s của v1. v2 cho phép tới trần ROE và profile "aggressive"
   lấy trần.
3. `ports_top1000` không có cổng 6379 của `ports_admin`. Theo quy tắc "chỉ bậc lớn nhất", `fixed_aggressive` không dò 6379.
4. `cd_tech_specific` chỉ chạy khi đã nhận diện công nghệ (như mọi chính sách).
5. Cả 3 profile đều không có nguồn wayback/RDAP. Lab không có Internet; xem TASK 34a cho bản "v2+passive" ngoài số liệu GĐ1.

**Test:**
- tính tiền tố: run B = 10000 cắt về B khớp `prefix_cut`;
- ngân sách không vượt;
- tốc độ: `fixed_low` có net_max_1s ≤ 6 = 5 + 1, hai profile còn lại ≤ 41;
- tập action đúng bảng trên;
- module chính sách không import bộ chấm/GT.
