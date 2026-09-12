# WSTG-INFO-05 — Review Webpage Content for Information Leakage

- **Chuẩn:** OWASP WSTG · mục *Information Gathering*
- **Loại recon:** chủ động nhẹ — tải trang như trình duyệt bình thường rồi *đọc kỹ những gì đã nhận*
- **Mục tiêu:** tìm thông tin nhạy cảm bị lộ trong nội dung front-end (comment, metadata, JavaScript, source map).

> **Ý chính:** Lập trình viên thường *vô tình để lại* thông tin không nên công khai ngay trong mã front-end gửi về client. Soi kỹ nội dung đó để nhặt ra rò rỉ.

---

## 1. Comment & metadata trong HTML
- Comment HTML bắt đầu bằng `<!--`. Hay chứa thông tin debug bị quên gỡ khi lên production.
- Cần tìm: câu **SQL**, **username/mật khẩu**, **IP nội bộ**, thông tin **debug**.
  - Vd: `<!-- Query: SELECT id, name FROM app.users WHERE active='1' -->`
  - Vd: `<!-- Use the DB administrator password for testing: f@keP@a$$w0rD -->`
- Thông tin phụ để *dựng hồ sơ* ứng dụng:
  - Phiên bản HTML / DTD (`strict.dtd`, `loose.dtd`, `frameset.dtd`);
  - Thẻ `<META>`: `Author` (profiling), `Refresh` (chuyển hướng), `keywords`, `robots` (điều khiển index ở cấp trang).

## 2. Mã JavaScript (điểm nặng nhất)
- Web hiện đại dùng nhiều JS phía client (React/Angular/Vue) -> hay **hardcode thông tin nhạy cảm vào biến JS**.
- Soi cả:
  - JS **inline** giữa `<script>...</script>`;
  - File `.js` **ngoài** (tên trong thuộc tính `src`).
- Cần tìm:
  | Loại | Ví dụ |
  |---|---|
  | API key | Google Maps key, reCAPTCHA key |
  | IP nội bộ | `"BASE_BACKOFFICE_API":"https://10.10.10.2/api"` |
  | Route nhạy cảm | `"ADMIN_PAGE":"/hidden_administrator"` |
  | Credential | S3 access key/secret; `tcp://postgres:1234@localhost/postgres` |
- **Kiểm giới hạn API key:** key có bị giới hạn theo service / IP / HTTP referrer không?
  - Vd Google Maps key chỉ giới hạn theo *API* (không theo *IP*) -> người khác vẫn gọi được -> **chủ site trả tiền** cho lưu lượng đó.

## 3. Source map files (`.map`)
- "Source map" = file nối bản JS/CSS đã **minify/uglify** trở lại **mã gốc dễ đọc** (dùng để debug).
- Nếu lỡ đẩy lên production -> lộ toàn bộ source, dễ tìm lỗ hổng.
- Cách tìm:
  - Source map thường tự nạp khi mở **DevTools**;
  - Hoặc **thêm đuôi `.map`** sau file JS: `/static/js/main.chunk.js` -> thử `/static/js/main.chunk.js.map`.
- Nội dung có mảng `sources` -> lộ **đường dẫn hệ thống + cấu trúc project** (vd `/home/sysadmin/cashsystem/src/actions/...`).

---

## 4. Công cụ
- `wget`, `curl`, **"view source"** của trình duyệt, và *đọc kỹ bằng mắt*.
- **Burp Suite** (proxy/parse).
- **Waybackurls** (lấy URL cũ).
- **Google Maps API Scanner** (kiểm key).
- Tham khảo: **KeyHacks** (cách kiểm/khai thác các loại key bị lộ).

---

## 5. Điểm cần nhớ
- Ba nơi soi: **comment/metadata HTML · mã JavaScript · source map**.
- Nặng nhất là **JavaScript**: web hiện đại đẩy nhiều logic ra client nên hay lộ key/IP/route/credential.
- Source map (`.map`) biến JS đã nén thành mã gốc đọc được -> lộ cả cấu trúc thư mục.
- Rò rỉ ở đây = *sơ suất của lập trình viên* (quên gỡ comment/debug, hardcode secret, đẩy `.map` lên production).