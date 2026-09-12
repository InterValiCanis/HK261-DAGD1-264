# WSTG-INFO-03 — Review Webserver Metafiles for Information Leakage

- **Chuẩn:** OWASP WSTG · mục *Information Gathering*
- **Loại recon:** chủ động nhẹ — có tải file từ máy chủ mục tiêu, nhưng chỉ là các file *công khai theo thiết kế* (request rất bình thường)
- **Mục tiêu:** phát hiện **đường dẫn/chức năng ẩn hoặc bị che** qua các file metadata; đồng thời moi thêm thông tin về công nghệ & con người.

> **Ý chính:** Các file metadata vốn được viết *cho máy đọc* (bot tìm kiếm, mạng xã hội…), nên chúng thường **liệt kê thẳng** những đường dẫn mà con người không thấy trên giao diện. Đó là thứ tester tận dụng.

---

## 1. `robots.txt`
- Nằm ở **web root**, khai báo cho bot theo *Robots Exclusion Protocol*: được/không được bò vào đâu.
- Chỉ thị chính:
  - `User-agent:` — áp cho bot nào (`Googlebot`, `bingbot`, hoặc `*` = mọi bot);
  - `Disallow:` — đường dẫn cấm bot;
  - `Allow:` — đường dẫn cho phép.
- **Nghịch lý hữu ích:** đường dẫn admin *không muốn lộ* lại hay nằm trong `Disallow` → thành một **danh sách gợi ý thư mục nhạy cảm** cho tester.
- ⚠️ `robots.txt` chỉ là "đề nghị lịch sự" — bot có thể phớt lờ. **Không phải cơ chế bảo mật.**
- Lấy về: `curl -O http://target/robots.txt` (hoặc `wget`).

## 2. Thẻ `<META>` (trong `<head>` mỗi trang HTML)
- **Robots META tag:** `<META NAME="ROBOTS" ...>` điều khiển index/follow ở cấp *từng trang*.
  - Không có thẻ → mặc định `INDEX,FOLLOW`.
  - Hai giá trị chặn: `NOINDEX`, `NOFOLLOW`.
- **META thông tin khác:** Open Graph (`og:*`), Twitter card (`twitter:*`), `application-name`, `theme-color`… → lộ **công nghệ đang dùng** và đôi khi thêm đường dẫn/chức năng để khám phá.

## 3. `sitemap.xml`
- File **có cấu trúc** khai báo các trang/video/file của site + quan hệ giữa chúng (làm cho search engine; tester dùng để khám phá site *đầy đủ hơn*).
- Có thể **lồng nhau**: một *sitemap index* trỏ tới nhiều sitemap con (vd Google `sitemap.xml` → `gmail/sitemap.xml` → danh sách URL cụ thể).

## 4. `security.txt`
- Vị trí: web root **hoặc** `/.well-known/security.txt`.
- Chuẩn đề xuất để site công bố **chính sách bảo mật + đầu mối liên hệ**.
- Giá trị cho tester: thêm đường dẫn/tài nguyên; thông tin **bug bounty**; đầu mối cho OSINT / social engineering.

## 5. `humans.txt`
- File text giới thiệu **những người** xây website; hay chứa thông tin nghề nghiệp/tuyển dụng → hữu ích cho **OSINT về con người**.

## 6. Các file `/.well-known/` khác
- Nhiều RFC / Internet draft quy định file chuẩn trong thư mục `.well-known/`.
- Tester có thể lập danh sách từ các RFC đó → đưa cho **crawler/fuzzer** kiểm tra sự tồn tại/nội dung.

---

## 7. Cách test & công cụ
- Tải file: `curl`, `wget`.
- Xem thẻ meta: **View Source / Dev Tools** của trình duyệt.
- Công cụ DAST tự parse mấy file này khi spider/crawl: **Burp Suite**, **ZAP**.
- Tìm nhanh: Google Dork (vd `inurl:`).

---

## 8. Điểm cần nhớ
- Đây là recon **chủ động nhẹ**: chỉ lấy các file *vốn công khai theo thiết kế*.
- Vì các file này viết *cho máy*, chúng hay để lộ đường dẫn/công nghệ/con người mà giao diện không hiện.
- `robots.txt` `Disallow` = danh sách gợi ý thư mục nhạy cảm, **không** phải rào bảo mật.
- Bộ file điển hình cần xem: `robots.txt`, thẻ `<META>`, `sitemap.xml`, `security.txt`, `humans.txt`, và các file trong `/.well-known/`.