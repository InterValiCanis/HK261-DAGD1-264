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

## SỬA GIAO THỨC HIỆU CHUẨN (SV quyết chat 12/12 02:44, TRƯỚC khi có kết quả hiệu chuẩn lần 3 @ba2dbea)

- `compare_runs --calib`: lệch thuộc nguồn bất định **phía mục tiêu** đã khai — mục 2 (4 trang liệt kê Juice Shop
  `/ftp`, `/ftp/quarantine`, `/encryptionkeys`, `/support/logs`, serve-index khai Content-Length > byte gửi) — và fact /
  chi phí suy TRỰC TIẾP từ các trang này (mục con của chúng; chi phí các lần gọi đọc/tải chúng: crawl_shallow, crawl_deep,
  crawl_deep_large, dirlist_expand, extracted_verify, ≤ 19 đơn vị / action) được **MIỄN** khỏi cost_equal / facts_equal.
- MỌI lệch khác vẫn phải = 0 tuyệt đối (kể cả nguồn 1 Nuclei — đã sửa bằng `-pc 1`, không miễn).
- Kết quả in hai phần: "đạt tuyệt đối ngoài nguồn đã khai" + bảng lệch thuộc nguồn đã khai (số request, fact) theo máy.
- Giữ bản sửa đọc lại thân ngắn (round2-prep ba2dbea). KHÔNG áp ngược cho các lần hiệu chuẩn trước.
- Bản máy đọc: `nondeterministic_sources.json` (`exempt_calib: true` ở nguồn `juice_truncated_listing`).

## KHÔNG hiệu chuẩn lại cho thay đổi 429 (SV quyết chat 12/12 10:09) — thay bằng bằng chứng

Thư viện TASK 28 (AIMD theo origin khi 429, round2-prep 3afbe59, hash 6f995179…) KHÔNG hiệu chuẩn lại; phạm vi: máy nhà +
Azure. Lý do: (a) run hiệu chuẩn lần 3 t01-s1 @ba2dbea có 0 phản hồi 429 (máy nhà 0/85 929, Azure 0/85 940) → cơ chế mới
không kích hoạt trên biến thể hiệu chuẩn; (b) test `tests/test_aimd_429.py`: origin không trả 429 → chuỗi request, thời
điểm và chi phí thực không đổi. Nếu (a) sai thì phải DỪNG và báo SV (không xảy ra).
