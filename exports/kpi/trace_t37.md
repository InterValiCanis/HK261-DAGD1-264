# Truy vết dữ liệu thô → kết quả (TASK 37a mục 3a)

**Bổ sung sau pilot.** Một lượt *truy vết được* khi MỌI tệp log thô khai trong `run_manifest.json` (proxy, Zeek, Suricata) còn bản đúng sha256. Phần trăm cắt xuống một chữ số thập phân, không làm tròn lên. Danh sách từng lượt, thư mục dựng, commit và nơi lưu: `trace_t37.json`.

| Thí nghiệm | Số lượt có kết quả | Truy vết được | % | Ghi chú |
|---|---:|---:|---:|---|
| Vòng 0 (P4) | 8 | 1 | 12,5 % | 39 tệp log của 7 biến thể bị ghi đè ngày 11/12 (`exports/gt_v3/incident_round0_logs.md`). Còn t04-s1 (bản lưu riêng). |
| Vòng 1 | 8 | 8 | 100,0 % |  |
| Vòng 2 | 8 | 8 | 100,0 % |  |
| Vòng 2, chạy lại 429 (t03) | 2 | 2 | 100,0 % |  |
| EV6 | 20 | 1 | 5,0 % | 19/20 lượt mất log thô (proxy, Suricata, Zeek) vì mọi lượt dựng chung `build/t01-s1`; chỉ còn lượt cuối r05_10. Còn lại mỗi lượt: ev6_row.json, waf_audit.log, policy_log, policy_result, run_manifest (sha256 của log đã mất). |
| Pilot | 288 | 288 | 100,0 % |  |
| 32b | 24 | 24 | 100,0 % |  |
| 32c B=1000 | 144 | 144 | 100,0 % |  |
| 32d | 144 | 144 | 100,0 % |  |
| supp32m | 200 | 200 | 100,0 % |  |
| **Tổng** | **846** | **820** | **96,9 %** | |

Không tính supp32m: 620/646. 32c B=2500/5000/10000 (TASK 38) đang chạy, chưa tính.

## Phần mất

- Vòng 0: 7/8 lượt. Số vòng 0 theo GT v3 là bản xấp xỉ, tính từ fact đã commit.
- EV6: 19/20 lượt. Kết luận EV6 dựa trên số đếm đã trích (`ev6_row.json`); không tính lại được từ cảnh báo gốc, trừ lượt r05_10.
- Mọi lượt: sự kiện của bộ bắt gói trên bridge bị xoá theo chính sách sau khi ghi sha256 và số đếm, nên không kiểm lại được từng gói.

## Kết quả không có lượt lab riêng

| Kết quả | Tính từ | Truy vết |
|---|---|---|
| EV1, EV2, EV3 | Ảnh ghim digest, thiết kế và cấu hình range | Mã và manifest trong git; không có log lượt chạy |
| EV4, EV5 | Vòng 0, 1, 2 | Theo các dòng vòng 0–2 ở trên |
| EV7, EV8 | `exports/ev/ev7_heldout*.json`, `ev8.json`, hạt giống đã khoá | Tệp kết quả trong git; log khởi động không nằm trong phép kiểm này |
| TASK 36 | Pilot, vòng 2, EV6, 32b | Script và đầu vào trong git; phần dùng EV6 chịu giới hạn mất log ở trên |
