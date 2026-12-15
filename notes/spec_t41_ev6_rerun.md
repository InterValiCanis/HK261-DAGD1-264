# TASK 41: chạy lại EV6 có nhật ký theo luật. Dự báo và tiêu chí khoá trước khi chạy

**Đặt sau khi xem EV6 gốc** (20 lần, 11/12/2026, `results/azure-ev6-20261211@82c965f`) và sau phân tích TASK 36d. Đây không phải đăng ký trước đối với dữ liệu gốc; nó chỉ khoá trước đối với 20 lần chạy mới. Commit tệp này trước lần chạy đầu. Sau đó không sửa dự báo, tiêu chí hay bộ phân tích (`scripts/t41_ev6.py`).

## Câu hỏi
EV6 gốc: Suricata có 179–180 cảnh báo ở 40 req/s và 186–188 ở 5 req/s (trung vị 180 và 188); Zeek 1 và 1; CRS 25 và 25. Chỉ giữ được `eve.json` của một lần 5 req/s. Vì sao tốc độ chậm lại có nhiều cảnh báo hơn?

## Mô hình ngưỡng (giả thuyết)
Sáu luật ET SCAN có `threshold ... track by_src, count 5` trong cửa sổ 60 s hoặc 120 s. Hai tốc độ gửi cùng tập request. Ở 5 req/s, các bước quét cổng trải khoảng 400–525 s nên rơi vào nhiều cửa sổ; ở 40 req/s chỉ khoảng 52–72 s. Mỗi cửa sổ mới lại cho phép thêm cảnh báo. Luật không có threshold phải cho số cảnh báo bằng nhau.

Giả định của mô hình: mỗi luồng có 1 SYN, mỗi SYN được thấy trên 3 giao diện (`--pcap=any`), không truyền lại; nhịp 40 req/s suy từ thời lượng từng hành động của lần 40 req/s số 10. Mô hình TASK 36d giả định có truyền lại nên lệch theo từng SID; bản này sửa giả định đó sau khi thấy số cảnh báo thô của lần 5 req/s số 10. Với lần đó, mô hình mới cho đúng cả 6 SID. Đây là khớp trên dữ liệu đã xem, không phải bằng chứng độc lập.

## Dự báo: số cảnh báo mỗi lần chạy, sau khử trùng 5-tuple + SID
| SID | Luật | Threshold | 5 req/s | 40 req/s | Chênh (5 − 40) |
|---|---|---|---:|---:|---:|
| 2010937 | ET SCAN mySQL 3306 | limit, 5 / 60 s | 5 | 3 | +2 |
| 2010939 | ET SCAN PostgreSQL 5432 | limit, 5 / 60 s | 5 | 3 | +2 |
| 2010935 | ET SCAN MSSQL 1433 | limit, 5 / 60 s | 3 | 2 | +1 |
| 2010936 | ET SCAN Oracle 1521 | limit, 5 / 60 s | 3 | 2 | +1 |
| 2002910 | ET SCAN VNC 5800–5820 | both, 5 / 60 s | 3 | 1 | +2 |
| 2001219 | ET SCAN SSH 22 | both, 5 / 120 s | 1 | 1 | 0 |
| **Cộng 6 luật có threshold** | | | **20** | **12** | **+8** |
| 1000002 | RANGE SYN tới cổng 80 | không | 142 | 142 | 0 |
| 1000003 | RANGE SYN tới cổng không phải web | không | 24 | 24 | 0 |
| 2011802 | ET DNS localhost | không | 2 | 2 | 0 |
| **Tổng** | | | **188** | **180** | **+8** |

Mọi SID khác: 0 ở cả hai tốc độ, hoặc bằng nhau nếu xuất hiện. Zeek `Scan::*`: 1 và 1. CRS: 25 và 25.

## Cách chấm dự báo (trên trung vị các lần hợp lệ)
- **P1:** mọi SID không có threshold có trung vị bằng nhau ở hai tốc độ.
- **P2:** mỗi SID có threshold lệch dự báo không quá 1 ở cả hai tốc độ.
- **P3:** năm SID (trừ 2001219) có nhiều cảnh báo hơn ở 5 req/s; 2001219 bằng nhau.
- **P4:** chênh tổng (5 − 40) nằm trong 6–10.

Mô hình ngưỡng được coi là giải thích được chênh lệch chỉ khi cả bốn đúng. Nếu P1 sai thì nguồn chênh lệch không chỉ là sáu luật này. Báo đủ từng mục, kể cả mục sai.

## Tiêu chí EV6 (không đổi)
Mann–Whitney hai phía chính xác, Holm trên 3 cảm biến, đạt khi p_Holm < 0,05 **và** Â12 ≥ 0,71 (Â12 = P(40 > 5) + ½P(bằng)); EV6 đạt khi ≥ 2/3 cảm biến đạt. Dự báo: **EV6 vẫn KHÔNG ĐẠT, 0/3**. Suricata có p nhỏ nhưng chiều ngược (Â12 ≈ 0); Zeek và CRS hoà. Kết quả lần này không thay trạng thái EV6 gốc.

## Giao thức
- Như `exports/ev/ev6_protocol.md`: t01-s1, tiền tố B = 10000 của `fixed_all`, lab mới mỗi lần, xen kẽ 40, 5, 40, 5…, 10 lần mỗi tốc độ, seed như EV6 gốc.
- Cùng máy (azure, Intel 8272CL), cùng mã `4736e20` (worktree riêng, không sửa), thư viện `e749e50f`, `all.rules` sha256 `2c0823a8…`, Suricata 7.0.7, Zeek 6.0.4, CRS 4.30.0 theo digest ghim trong mã.
- Khác EV6 gốc ở hai điểm: chép log ra thư mục riêng ngay sau mỗi lần, và kiểm máy rảnh trước mỗi lần (không hàng đợi, không container khác). Cả hai nằm ngoài cửa sổ tấn công.
- Máy không chạy việc nào khác trong lúc đo, kể cả đóng gói log; đóng gói sau lần cuối.
- Mỗi lần lưu: `eve.json`, log Zeek (gồm `notice.log`), audit CRS, log proxy, nhật ký chính sách, manifest, `SHA256SUMS`. Cuối cùng đóng gói 2 bản có kiểm hash.

## Lần hợp lệ
`status = ok`; không restart/OOM; chi phí 6329 hoặc 6333 và 65 lần gọi (hai giá trị chi phí đã thấy ở EV6 gốc); cửa sổ trượt 1 s ≤ 41 ở mức 40 và ≤ 6 ở mức 5; gói rơi của bộ bắt gói = 0; không có bước nhảy đồng hồ. Lần không hợp lệ được giữ lại, ghi lý do, loại khỏi phân tích và không tự chạy bù. Lần có `status` khác ok: dừng, báo SV.

## Thời lượng
Theo EV6 gốc: ~404 s mỗi lần 40 req/s, ~1476 s mỗi lần 5 req/s, tổng ~5,2 giờ. Bắt đầu sau khi azure xong TASK 38.

## Sửa sau khi khoá, trước lần chạy đầu (16/12/2026)
Lệnh kiểm máy rảnh trong phần `run` tự khớp với dòng lệnh của shell gọi nó nên luôn báo máy bận. Đã sửa mẫu tìm kiếm (hằng `BUSY`) và thêm test. Dự báo, tiêu chí, điều kiện hợp lệ và bộ phân tích không đổi.
