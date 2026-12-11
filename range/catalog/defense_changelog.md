# Nhật ký thay đổi phòng thủ (cảm biến) — range-v2

Mọi thay đổi cảm biến ghi TRƯỚC khi chạy phép thử dùng nó. Không chỉnh ngưỡng theo dữ liệu.

## 2026-12-11 — EV6 (TASK 18b, SV duyệt 11/12 ~16:15)
- **Zeek: 9.0.1 → 6.0.4 (LTS)** — `zeek/zeek@sha256:0e2627b9cdad9a3c6f130f67693f79da822cfff61d7c995b575d104454f0f070`
  (tag `6.0`). Lý do: `policy/misc/scan.zeek` (phát hiện quét có trạng thái, cửa sổ thời gian) đã bị gỡ khỏi Zeek từ 6.1;
  6.0 là nhánh LTS cuối còn kịch bản này in-tree. Bản 9.0.1 cũ không có scan.zeek (RESULT 18).
- **Bật `misc/scan` với ngưỡng MẶC ĐỊNH** (đọc từ image, không redef): `port_scan_threshold = 15` cổng / `port_scan_interval
  = 5min`; `addr_scan_threshold = 25` địa chỉ / `addr_scan_interval = 5min`. Sự kiện: `Scan::Port_Scan`,
  `Scan::Address_Scan` trong `notice.log`. Zeek thụ động (bắt gói), không ảnh hưởng phản hồi ứng dụng hay GT.
- **CRS: KHÔNG thêm plugin chống DoS.** Plugin bắt buộc tự đặt 3 tham số (không có mặc định), và cơ chế hết hạn dựa
  trên `expirevar` không được libmodsecurity v3 hỗ trợ đầy đủ. CRS 4.30.0 giữ nguyên (PL1 chặn / PL2 phát hiện) — là một
  góc nhìn có thể không phân biệt được tốc độ; báo trung thực.
- **Suricata ET Open: giữ nguyên** (hash ghim trong compose.py).
- Ảnh hưởng: mọi run dựng sau commit này dùng Zeek 6.0.4 + misc/scan (chế độ full; ceiling chỉ khi needs_zeek). Hash
  manifest không đổi (cảm biến không thuộc manifest logic).
