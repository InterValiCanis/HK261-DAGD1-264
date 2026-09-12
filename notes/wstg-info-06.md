# WSTG-INFO-06 — Identify Application Entry Points

- **Chuẩn:** OWASP WSTG · mục *Information Gathering*
- **Loại recon:** chủ động — duyệt/tương tác đầy đủ với ứng dụng, soi từng request/response qua proxy
- **Mục tiêu:** tìm & lập bản đồ mọi **điểm vào (entry/injection point)** — nơi dữ liệu do người dùng kiểm soát đi vào app.

> **Ý chính:** Trước khi test lỗ hổng, phải biết *chỗ nào có thể "chọc" vào*. Entry point = mọi nơi input người dùng đi vào: tham số GET/POST, hidden field, header, cookie, body. Đây là bước chuẩn bị bắt buộc, chưa phải tấn công.

---

## 1. Cách làm cốt lõi
- Dùng **intercepting proxy** (Burp/ZAP) bắt *mọi* request-response khi đi qua ứng dụng.
- Ghi lại có hệ thống (gợi ý: **bảng tính**), mỗi khu vực gồm:
  - trang nào + số request (để tra lại);
  - tham số đáng chú ý;
  - loại request (GET/POST/...);
  - có xác thực không; có TLS không;
  - có phải quy trình nhiều bước; có WebSocket không; ghi chú khác.
- Map xong toàn bộ -> mới đi test từng chỗ.

## 2. Phía REQUEST — để ý gì
- **GET vs POST** dùng ở đâu (chú ý method hiếm PUT/DELETE — nếu cho phép hay lộ lỗ hổng).
- **Tham số POST** (trong *body*), đặc biệt **hidden field**:
  - gửi trong body, không thấy nếu không mở proxy/xem source;
  - thường chứa trạng thái, số lượng, **giá tiền**... dev không định cho sửa;
  - đổi giá trị hidden có thể đổi trang/dữ liệu/mức truy cập tiếp theo.
- **Tham số GET** (query string sau `?`), dạng `foo=bar`, nhiều tham số ngăn bởi `&`/`:`/...
  - nhận diện **tất cả** tham số (kể cả bị mã hoá) + biết cái nào app thực sự xử lý.
- **Header lạ/tuỳ biến** (vd `debug: false`).

## 3. Phía RESPONSE — để ý gì
- Nơi **`Set-Cookie`** (cookie đặt/sửa/thêm).
- **Redirect (3xx)**, mã **400** (nhất là **403 Forbidden**), **500** trong response *bình thường* (request chưa chỉnh).
- Header thú vị: vd `Server: BIG-IP` -> site có **load balancing** (server sau balancer cấu hình sai có khi phải gửi nhiều request mới trúng server yếu).

## 4. Ví dụ black-box (cách ghi nhận)
- **GET mua hàng:** `GET /buyme.asp?CUSTOMERID=100&ITEM=z101a&PRICE=62.50&IP=...` + cookie `SESSIONID` (base64) -> ghi hết tham số + cookie.
- **POST đăng nhập:** phần lớn tham số trong *body* (`user, pass, debug, fromtrustIP`) + header tuỳ biến `CustomCookie` -> ghi cả body param lẫn header lạ.

## 5. Gray-box
Làm như trên + **gặp lập trình viên** để biết nguồn nhập từ bên ngoài (SNMP trap, syslog, SMTP, SOAP): định dạng ra sao, web service đặt ở đâu — thứ black-box khó thấy.

## 6. OWASP Attack Surface Detector (ASD)
- Đọc **mã nguồn** -> lôi ra endpoint + tham số + kiểu dữ liệu.
- Thấy cả **endpoint không có link** (spider bỏ sót) và tham số không dùng ở client.
- Tính được **độ chênh bề mặt tấn công giữa 2 phiên bản**.
- Có plugin ZAP/Burp + CLI (xuất JSON) -> dùng được khi không có mã nguồn trực tiếp (khách xuất hộ JSON).

## 7. Công cụ & tham khảo
- Công cụ: **ZAP**, **Burp Suite**, **Fiddler**.
- Tham khảo: RFC 2616 (HTTP/1.1), OWASP Attack Surface Detector.

---

## 8. Điểm cần nhớ
- Entry point = **mọi nơi input người dùng đi vào**: GET/POST param, hidden field, header, cookie, body.
- Kỹ thuật trụ cột: **intercepting proxy + ghi chép có hệ thống**.
- Hidden field (POST body) là chỗ dễ bị bỏ sót mà lại nhạy cảm (giá/số lượng/trạng thái).
- Đây là bước *lập bản đồ bề mặt tấn công*, tiền đề cho mọi test injection sau này — chưa tấn công.