# Lệch Nuclei giữa 3 máy khi hiệu chuẩn (t01-s1, commit a615eb2)

Nguồn: như `calib_crawl_divergence.md` (log proxy cắt theo action bằng `measure.http_proxy`; mọi request Nuclei lệch đều
qua proxy - `http_direct` = 0).

| action | origin | máy nhà | azure | oracle |
|---|---|---|---|---|
| nuclei_tech | https://store.example.lab:443 | 602 | 603 | 604 |
| nuclei_exposure_info | https://store.example.lab:443 | 335 | 328 | 332 |
| các action Nuclei khác | mọi origin | giống nhau | giống nhau | giống nhau |

Template lệch (so multiset (method, path) của request):
- `exposure/swagger-api.yaml` (max-request 59; `payloads.paths` 19 đường dẫn x tiền tố; `stop-at-first-match: true`):
  máy nhà gửi thêm 7 GET (`/api/api-docs/swagger.{json,yaml}`, `/api/apidocs/swagger.{json,yaml}`,
  `/api/swagger-ui/swagger.{json,yaml}`, `/api/swagger/swagger-ui.html`) so với Azure, 3 so với Oracle. Khớp đầu tiên khác:
  máy nhà/Oracle `api-docs/swagger.json`, Azure `api-docs/swagger.yaml` -> chính là fact lệch (`facts_equal` của Azure).
- `tech/graphql-detect.yaml` (max-request 124; payloads; `stop-at-first-match: true`): khác tập POST graphql
  (máy nhà `/v4/graphiql`, `/v3/subscriptions`; Azure/Oracle `/graphiql.min.css`, `/graphql.php`, `/v4/graphql/console`),
  ±1-2 request.
- 1 request/lần chạy mang tham số ngẫu nhiên (`/?<rand>=../../etc/passwd&...md5(<rand>)`) - khác chuỗi nhưng cùng số
  lượng (template dùng randstr; không gây lệch chi phí).
- Không phải retry/timeout: lệnh chạy `-retries 0`; số dòng proxy = số đơn vị đo; không có 5xx/timeout trong các request
  lệch.

Nguyên nhân: runner chạy Nuclei với `-c 1 -bs 1` nhưng KHÔNG đặt `-pc` (payload-concurrency, mặc định 25) -> payload
của MỘT template gửi song song; với `stop-at-first-match`, số request đã bay trước khi khớp đầu tiên dừng template, và
đường dẫn khớp đầu tiên, phụ thuộc thời gian phản hồi của từng máy. Tốc độ vẫn được `-rl 40` khống chế (Nuclei net_max
<= 81 ở cả 3 máy).

Hướng (cần SV quyết; đổi lệnh Nuclei = đổi hành vi thư viện đã khoá): thêm `-pc 1` để thứ tự payload tất định
(chi phí/khớp đầu tiên lặp lại giữa máy), hoặc khai báo Nuclei là nguồn bất định khi so `cost_equal`/`facts_equal`.
