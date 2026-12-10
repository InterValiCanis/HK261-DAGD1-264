# Lệch `crawl_deep` giữa 3 máy khi hiệu chuẩn (t01-s1, commit a615eb2)

Nguồn (chỉ đọc): `lib_log.jsonl` của run đo trần hiệu chuẩn (`exports/p4/calib_work/ceiling/slots/s1/t01-s1/`) trên mỗi
máy + log truy cập proxy Traefik `build/t01-s1@s1/logs/proxy/access.log.zst`. Dòng của attacker (10.20.250.5) được cắt
theo action bằng chính `measure.http_proxy` của runner (tổng khớp: 27521 / 27511 / 27520 dòng = số đếm).

| máy | crawl_deep store (trang) | chi phí |
|---|---|---|
| may-nha | 100 | 326 |
| azure | 96 | 322 |
| oracle | 100 | 326 |

- Các origin khác của crawl_deep (Grafana IP/tên, nginx) giống hệt nhau.
- Request ĐẦU TIÊN lệch: chỉ số 46 của `crawl_deep https://store.example.lab:443`. Máy nhà/Oracle tiếp tục với
  `/ftp/quarantine/juicy_malware_{linux_amd_64,linux_arm_64,macos_64,windows_64.exe}.url`; Azure KHÔNG có 4 request này
  (đi thẳng `/login`). Không có request nào chỉ Azure có.
- Nguồn 4 liên kết: trang liệt kê `/ftp/quarantine` của Juice Shop (serve-index). Lỗi đã biết: Juice khai
  `Content-Length: 9624` nhưng chỉ gửi 9596 byte; proxy ghi 9596 byte gửi đi ở CẢ 3 máy, nhưng số byte attacker ĐỌC được
  trước khi kết nối đóng thay đổi theo lần chạy. Bằng chứng cùng gói: ở bước `dirlist_expand`, attacker Oracle đọc 7879
  byte (0 mục) trong khi máy nhà/Azure đọc 9596 byte (4 mục) (`lib_result.listing_truncated`). Lúc `crawl_deep`, Azure
  rơi vào trường hợp đọc thiếu -> trang liệt kê không còn liên kết -> 4 trang ít hơn (96 < 100, không chạm trần trang).
- Không phải: thứ tự phản hồi song song (crawl tuần tự, 46 request đầu giống hệt), không phải giới hạn số trang.
- Liên kết `swagger.yaml`/`swagger.json` KHÔNG đến từ crawl: fact đó do `nuclei_exposure_info` (xem
  `calib_nuclei_divergence.md`).

Kết luận: nguồn bất định là phản hồi bị cắt của Juice Shop (Content-Length sai) qua proxy - đã biết, đã được oracle xử lý
(listing_source = backend) và attacker ghi nhận (`listing_truncated`), nhưng VẪN làm lệch chi phí/fact của crawl giữa
các lần chạy và giữa máy. Không sửa thư viện (chỉ điều tra). Hướng (cần SV quyết): coi trang liệt kê bị cắt là nguồn bất
định khai báo khi so máy (so `cost_equal` trừ request sinh ra từ trang `short`), hoặc attacker đọc lại trang `short`.
