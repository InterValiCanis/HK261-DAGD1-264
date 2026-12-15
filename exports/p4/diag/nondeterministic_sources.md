# Nguồn bất định đã khai (so sánh nhiều máy / lặp lại)

Quyết định SV 11/12/2026 06:40 (TASK 10): KHÔNG đổi tiêu chí `compare_runs --calib` (cost_equal, facts_equal vẫn so bằng tuyệt đối), KHÔNG sửa thư viện. `compare_runs --calib` chỉ GẮN NHÃN "lệch thuộc nguồn bất định đã khai" khi MỌI lệch fact/chi phí đều nằm trong danh sách dưới (kết quả vẫn in LECH). Bản máy đọc: `nondeterministic_sources.json` (cùng thư mục).

## 1. Nuclei payload-concurrency (công cụ) — HOÃN `-pc 1`

- Runner chạy Nuclei `-c 1 -bs 1` nhưng không đặt `-pc` (mặc định 25): payload của một template gửi song song; với `stop-at-first-match` số request và đường dẫn khớp đầu tiên phụ thuộc thời gian phản hồi.
- Template: `exposure/swagger-api` (64 đường dẫn), `tech/graphql-detect` (124). Action: `nuclei_tech`, `nuclei_exposure_info`.
- Định lượng (hiệu chuẩn 3 máy @a615eb2, t01-s1): chênh ≤ 7 request/action (store: nuclei_tech 602/603/604, nuclei_exposure_info 335/328/332); recall macro KHÔNG đổi (0,6687 cả 3 máy); fact lệch: endpoint khớp đầu tiên `api-docs/swagger.json` vs `api-docs/swagger.yaml` (+ exposure kèm theo).
- Ngưỡng gắn nhãn: |chênh chi phí| ≤ 7 mỗi action; fact lệch có đường dẫn thuộc payload của 2 template.
- ĐÃ LÊN LỊCH: `-pc 1` ở phiên bản thư viện kế tiếp (xem `range/catalog/library_changelog.md`). Bằng chứng: `calib_nuclei_divergence.md`.

## 2. Trang liệt kê bị cắt của Juice Shop (phía mục tiêu)

Juice Shop (serve-index) khai `Content-Length` lớn hơn số byte gửi thật; số byte attacker đọc được trước khi kết nối đóng thay đổi theo lần chạy (vd `/ftp/quarantine`: 9596 hoặc 7879 byte) → số liên kết và trang crawl/dirlist sinh ra thay đổi. Oracle lấy lại từ backend (`listing_source`), attacker ghi `listing_truncated`.

| trang | Content-Length khai | byte gửi | số mục |
|---|---|---|---|
| /ftp | 11341 | 11329 | 11 |
| /ftp/quarantine | 9624 | 9596 | 4 |
| /encryptionkeys | 7958 | 7955 | 2 |
| /support/logs | 8923 | 8893 | 2 |

- Action ảnh hưởng: `crawl_shallow`, `crawl_deep`, `crawl_deep_large`, `dirlist_expand`. Ngưỡng gắn nhãn: |chênh chi phí| ≤ 19 mỗi action (tổng số mục của 4 trang); fact lệch nằm dưới một trong 4 trang. Bằng chứng: `calib_crawl_divergence.md` (Azure thiếu 4 trang `/ftp/quarantine/*.url` ở crawl_deep).

## Bổ sung 15/12/2026 (SV 08:45, nhãn "đã xem dữ liệu"): hai nguồn phía lab thấy ở lượt lặp 32d

Chỉ dùng khi đối chiếu lượt lặp 32d với pilot. `compare_runs --calib` không đọc mục này, nên nhãn hiệu chuẩn giữ nguyên. Bằng chứng: `exports/p7/supp32d_compare.json` (138/144 lượt trùng tuyệt đối: `_r1` 70/72, `_r2` 68/72; bản ghi trước chỉ so `_r2`). Cả 6 lượt lệch có recall, thứ tự hành động và số lần gọi giống pilot.

3. **Số đơn vị chi phí ở t03-s2 (5 lượt).** `extracted_verify` và `cd_tech_specific` lệch 1–3 đơn vị: fixed_all 7720 → 7719 (`_r2`), greedy_static 900 → 903 và ucb 925 → 926 (giống nhau ở `_r1` và `_r2`). Nguyên nhân gốc chưa xác định.
4. **Id tự tăng của WordPress ở t02-s2 (1 lượt, greedy_static `_r2`).** `/wp-json/wp/v2/navigation/51/*` ở pilot thành `/navigation/48/*` ở lượt lặp. Chi phí và số fact (340) không đổi.

**Nguyên nhân của nguồn 3 (xác định tối 15/12/2026 khi đối chiếu supp32m, đã xem dữ liệu):** số lần gửi lại sau 429 của Caddy ở t03. Ở cả 5 lượt 32d và 34 bước supp32m lệch chi phí tại t03, số quan sát (`obs_n`) bằng nhau, chỉ số request gửi khác. Ngưỡng 1–3 đơn vị ở trên chỉ đúng cho 32d; ở supp32m mức lệch lớn nhất là 42 đơn vị mỗi hành động (`cd_backup_config`, ~2700 đơn vị). Khi ngân sách sắp hết, phần lệch này có thể đổi hành động kế tiếp (3/200 lượt). Bằng chứng: `exports/p7/supp32m_summary.md`.
