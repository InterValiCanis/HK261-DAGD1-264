# WSTG-INFO-02 — Fingerprint Web Server

- **Chuẩn:** OWASP WSTG · mục *Information Gathering*
- **Loại recon:** chủ động (active) — gửi request thẳng tới máy chủ mục tiêu
- **Mục tiêu:** xác định **loại + phiên bản** web server (Apache / nginx / lighttpd / …) để từ đó tra lỗ hổng đã biết theo phiên bản.

> **Ý chính:** Kích cho web server *phản hồi gì đó*, rồi so phản hồi với một **cơ sở dữ liệu các phản hồi/hành vi đã biết** để suy ra loại & phiên bản server. Đây là mục *chủ động* đầu tiên: bắt đầu tương tác trực tiếp với mục tiêu (khác INFO-01 chỉ hỏi bên thứ ba).

---

## 1. Vì sao cần biết loại/phiên bản server
Server chạy phiên bản cũ, chưa vá, dễ dính **exploit đặc thù theo phiên bản** đã công bố. Biết chính xác loại + version giúp tester khoanh vùng lỗ hổng khả dĩ.

---

## 2. Ba kỹ thuật fingerprint

Nguyên lý chung: **elicit response → so với DB phản hồi đã biết → match ra loại server.**

### 2.1 Banner grabbing
Gửi một HTTP request bình thường, đọc **response header**, chú ý trường `Server:`.
- Công cụ: `telnet` (HTTP thường), `openssl` (qua SSL/TLS).
- Ví dụ header lộ thẳng:
  - `Server: Apache/2.4.41 (Unix)`
  - `Server: nginx/1.17.3`
  - `Server: lighttpd/1.4.54`
→ Rõ cả loại lẫn phiên bản.

### 2.2 Suy từ THỨ TỰ các header (khi banner bị giấu)
Site cẩn thận có thể sửa `Server:` thành giá trị vô nghĩa (vd `Server: Website.com`). Nhưng *thứ tự sắp xếp các trường header* vẫn là đặc trưng của từng loại server.
- Ví dụ trong tài liệu:
  - Apache: `Date → Server → Last-Modified → ETag → Accept-Ranges → Content-Length → Connection → Content-Type`
  - nginx & server-bị-giấu: cùng có `Server → Date → Content-Type`
  → đoán server-bị-giấu là **nginx**.
- ⚠️ **Không chắc chắn:** nhiều server có thể trùng thứ tự; trường có thể bị sửa/xoá. Chỉ là phỏng đoán.

### 2.3 Gửi request DỊ DẠNG (malformed) → xem trang lỗi mặc định
Ép server trả lỗi bằng request sai (vd dùng method bịa như `SANTA CLAUS`). Mỗi server có **trang lỗi mặc định khác nhau**:
- Apache: `400 Bad Request` + HTML template riêng;
- nginx: có khi in luôn `nginx/1.17.3` ở footer trang `404`;
- lighttpd: template XHTML đặc trưng.
→ Hiệu quả **ngay cả khi banner đã bị giấu**, vì trang lỗi mặc định lộ nhiều đặc điểm phân biệt.

---

## 3. Công cụ tự động
Làm nhanh hơn tay, gửi thêm nhiều probe đặc thù, có **CSDL phản hồi lớn** nên thường chính xác hơn:
| Công cụ | Dạng |
|---|---|
| Netcraft | online, quét site lấy thông tin (gồm web server) |
| Nikto | CLI, mã nguồn mở |
| Nmap | CLI (có GUI Zenmap) |

---

## 4. Remediation (phía phòng thủ)
Lộ thông tin server **tự nó chưa phải lỗ hổng**, nhưng hỗ trợ kẻ tấn công tìm exploit đúng phiên bản. Khuyến nghị:
- Che thông tin server trong header (vd module `mod_headers` của Apache);
- Dùng **reverse proxy đã hardened** làm lớp đệm giữa server và Internet;
- **Cập nhật** phần mềm + bản vá bảo mật thường xuyên.

---

## 5. Điểm cần nhớ
- Mục **chủ động đầu tiên**: bắt đầu gửi request thẳng tới mục tiêu.
- 3 cách theo thứ tự "kín → ồn": banner grab (request thường) → suy thứ tự header → request dị dạng (lạ, dễ bị để ý hơn).
- Nguyên lý chung không đổi: *gợi phản hồi → so với DB đã biết → match*.
- Ngay cả khi banner bị giấu, **thứ tự header** và **trang lỗi mặc định** vẫn để lộ manh mối.