# WSTG-INFO-04 — Enumerate Applications on Webserver
*(bản latest đổi tên: Attack Surface Identification — cùng nội dung)*

- **Chuẩn:** OWASP WSTG · mục *Information Gathering*
- **Loại recon:** hỗn hợp — dùng cả kỹ thuật thụ động (search engine, reverse-IP) lẫn chủ động (port scan, zone transfer)
- **Mục tiêu:** liệt kê **tất cả** ứng dụng web tồn tại trên hạ tầng trong phạm vi, không chỉ cái hiển nhiên.

> **Ý chính:** Quan hệ *1 IP ↔ 1 server* không còn đúng — một IP có thể chứa nhiều site/app dưới nhiều tên DNS, ở nhiều cổng, tại nhiều đường dẫn. Nếu chỉ test cái mình biết sẽ bỏ sót phần lớn bề mặt tấn công → phải làm **web application discovery**.

---

## 1. Vì sao ứng dụng bị "ẩn" — ba yếu tố

### Yếu tố 1: Base URL khác thường
- App không bắt buộc bắt đầu ở `/`. Cùng một tên miền có thể có `…/url1`, `…/url2`, `…/url3`.
- `…/` có thể chẳng trả về gì → app ẩn trừ khi biết đường dẫn. (Không phải "bí mật", chỉ là *không quảng bá*.)

### Yếu tố 2: Cổng không chuẩn
- Web thường ở **80 (http) / 443 (https)** nhưng có thể nằm ở **cổng TCP bất kỳ** (vd `:8080`, `:20000`).
- Tham chiếu: `http[s]://host:port/`.

### Yếu tố 3: Virtual Hosts
- DNS cho phép **1 IP ↔ nhiều tên** (không nhất thiết cùng domain).
- Server phân biệt bằng **header `Host:`** trong HTTP/1.1 → cùng IP trả nội dung khác nhau.
- Vd `192.168.1.100` phục vụ `www` / `helpdesk` / `webmail`.example.com.

---

## 2. Cách xử lý từng yếu tố

### Với Yếu tố 1 — URL ẩn (không thể chắc 100%)
- *Directory browsing* nếu server cấu hình sai.
- Search engine: `site:example.com` → lộ URL không hiển nhiên.
- **Đoán theo từ điển** đường dẫn hay gặp: `/webmail`, `/admin`, giao diện quản trị (vd Tomcat)…
- Vuln scanner hỗ trợ.

### Với Yếu tố 2 — cổng lạ (dễ kiểm)
- Quét **toàn bộ 64k cổng TCP** + nhận diện dịch vụ:
  ```
  nmap -Pn -sT -sV -p0-65535 <ip>
  ```
- Soi output tìm `http` hoặc dịch vụ **bọc SSL** (phải xác nhận có phải https).
- Ví dụ output: Apache@80, https@443, **Samba SWAT@901**, **Nessus daemon@1241** (SSL nhưng *không* phải https), MX4J HTTP@8000, Tomcat@8080.
- Cổng mập mờ → xác nhận bằng `telnet host port` + `GET / HTTP/1.0`, hoặc trình duyệt, hoặc `HEAD`/`GET` (lưu ý: `HEAD` có thể không được mọi server chấp nhận).
- Nessus: làm được + test thêm lỗ hổng server & cấu hình SSL, phát hiện app/giao diện phổ biến.

### Với Yếu tố 3 — virtual host (tìm tên DNS ↔ IP)
| Kỹ thuật | Cách làm | Ghi chú |
|---|---|---|
| **DNS Zone Transfer** | Tìm NS record (`nslookup`/`host`/`dig`) → xin transfer cả vùng | Giờ **hầu như bị từ chối**, nhưng cứ thử |
| **Inverse (PTR) query** | Đặt record type = PTR, tra IP → tên | Phụ thuộc có bản ghi PTR |
| **Web-based DNS search** | Dịch vụ web tra DNS theo domain (vd Netcraft Search DNS) | |
| **Reverse-IP services** | App web ánh xạ IP → nhiều hostname (Domain Tools, Bing `ip:x.x.x.x`, Webhosting Info, DNSstuff) | Kết quả *một phần* → dùng **nhiều dịch vụ** |
| **Googling** | Search engine tìm thêm tên/URL liên quan các domain mới phát hiện | |

---

## 3. Công cụ
- DNS: `nslookup`, `dig`, `host`.
- Search engine (Google, Bing…).
- Dịch vụ tra DNS / reverse-IP trên web.
- **Nmap** (quét cổng + `-sV` nhận diện dịch vụ).
- **Nessus** (quét + test lỗ hổng).
- **Nikto**.

---

## 4. Điểm cần nhớ
- Đây là mục **gộp** nhiều kỹ thuật (passive + active) để trả lời một câu: *"có bao nhiêu app trong phạm vi?"*
- Khung 3 yếu tố khiến app ẩn: **base URL khác thường · cổng lạ · virtual host**.
- Virtual host là chỗ tinh tế nhất: cùng 1 IP nhưng nhiều site, phân biệt bằng header `Host:`.
- Không kỹ thuật nào chắc chắn 100% cho URL ẩn — phải kết hợp nhiều nguồn (search engine + đoán từ điển + reverse-IP + scanner).