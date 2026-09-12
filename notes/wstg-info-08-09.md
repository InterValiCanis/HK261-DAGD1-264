# WSTG-INFO-08 — Fingerprint Web Application Framework

- **Chuẩn:** OWASP WSTG · mục *Information Gathering*
- **Loại recon:** chủ yếu thụ động (đọc header/cookie/HTML) + một phần chủ động ồn (dirbusting)
- **Mục tiêu:** xác định **framework/CMS/component** mà app dùng (WordPress, Joomla, Drupal, phpBB, CakePHP, Laravel, ASP.NET...).

> **Ý chính:** Gần như app nào cũng dựng trên phần mềm có sẵn. Biết đúng component -> biết ngay lỗ hổng/hướng tấn công đã công bố -> giảm mạnh công sức test. Nguyên lý: tìm *marker* rồi so với CSDL chữ ký đã biết; dùng **nhiều marker** cho chính xác.

> **Phân biệt INFO-02:** INFO-02 = fingerprint **web server** (Apache/nginx, tầng phục vụ). INFO-08 = fingerprint **application framework** (tầng ứng dụng bên trên).

---

## 6 nơi nhận diện framework

### 1. HTTP headers
- `X-Powered-By` (vd `Mono`, `PHP/5.4.16`); header khác như `X-Generator` (vd `Swiftlet`).
- Dễ tắt/nguỵ trang -> soi *mọi* header tìm rò rỉ.

### 2. Cookies (đáng tin hơn X-Powered-By)
- Cookie đặc trưng theo framework: `CAKEPHP`, `wp-settings` (WordPress), `laravel_session`, `phpbb3_`, `django`, `fe_typo_user` (TYPO3), `kohanasession`, `BITRIX_`...
- Ít ai đổi tên cookie (dù đổi được qua config) -> tin cậy hơn header.

### 3. HTML source code
- Marker: comment HTML; đường dẫn CSS/JS đặc trưng; biến script; thẻ `<meta name="generator">`.
  - `content="WordPress 3.9.2"`, `MediaWiki 1.21.9`, `Joomla!`, `Drupal 7`...
  - Marker riêng: `__VIEWSTATE` (ASP.NET), `<!-- ZK` (ZK), `ndxz-studio` (Indexhibit), `<body id="phpbb"` (phpBB).
- Thường ở `<head>` hoặc cuối trang.

### 4. File & folder đặc trưng -> dirbusting
- Mỗi component có cấu trúc thư mục riêng. Lôi ra bằng **forced browsing / "dirbusting"** = brute-force tên thư mục/file đã biết + đọc *mã phản hồi*.
- Ví dụ WordPress: `/wp-includes/` -> **403**, `/wp-admin/` -> **302** (redirect `wp-login.php`), `/wp-content/` -> **200** => chỉ dấu rõ là WordPress.
- Dirbust được cả thư mục plugin + phiên bản (vd `CHANGELOG` plugin Drupal lộ phiên bản dính lỗi).
- **Mẹo:** xem `robots.txt` trước. Wordlist tốt: **FuzzDB**.

### 5. File extension
- `.php` -> PHP · `.aspx` -> ASP.NET · `.jsp` -> Java Server Pages.

### 6. Error message
- Thông báo lỗi lộ đường dẫn (vd `wp-content`, `functions.php` -> WordPress nền PHP).

---

## Remediation
Đổi tên cookie / giấu đường dẫn / gỡ header = **"security through obscurity"** — chỉ làm chậm kẻ sơ đẳng, không phải giải pháp thật. Nên dồn công vào nâng nhận thức + bảo trì.

## Công cụ
- **WhatWeb** — một trong các công cụ tốt nhất, có sẵn trong Kali; khớp bằng text/regex/GHDB/MD5 hash/HTML tag; có chế độ **passive & aggressive**.
- **Wappalyzer** — extension trình duyệt, khớp regex trên trang đã tải, trả icon; đôi khi dương tính giả.

---

## Điểm cần nhớ
- INFO-08 = tầng **framework/CMS**; INFO-02 = tầng **web server**.
- 6 nơi: **header · cookie · HTML source · file/folder (dirbusting) · file extension · error message**.
- Cookie thường đáng tin hơn `X-Powered-By` (ít bị đổi).
- Về độ ồn: 5/6 nơi là đọc thụ động (kín); riêng **dirbusting** là brute-force chủ động (ồn).
- Dùng **nhiều marker** cùng lúc để tránh nhầm.