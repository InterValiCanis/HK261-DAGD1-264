# WSTG-INFO-01 — Search Engine Reconnaissance for Information Leakage

- **Chuẩn:** OWASP WSTG · mục *Information Gathering*
- **Loại recon:** thụ động (passive) — không gửi request tới máy chủ mục tiêu
- **Link:** https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/

> **Ý chính:** Dùng công cụ tìm kiếm + kho lưu trữ + công cụ OSINT để tìm ra thông tin nhạy cảm đã bị lộ về mục tiêu, mà không cần chạm vào hạ tầng của mục tiêu.

---

## 1. Vì sao thông tin rò rỉ được (cơ chế)

Search engine hoạt động theo ba bước: **crawl → index → rank**.
- **Crawl:** bot bò khắp web bằng cách đi theo link và đọc *sitemap*, tải nội dung trang về.
- **Index:** đánh chỉ mục nội dung theo thẻ (`<title>`, meta…) để trả kết quả liên quan.
- **Rank:** khi có truy vấn, engine xếp hạng và trả về trang phù hợp nhất.

Chỗ rò rỉ nằm ở bước **index**: engine đánh chỉ mục *mọi thứ nó bò tới được*, bất kể chủ site có muốn công khai hay không. Chủ site chặn bằng:
- `robots.txt` (liệt kê trang không muốn bot lấy),
- thẻ meta `noindex`,
- xác thực / công cụ gỡ nội dung mà engine cung cấp.

**Nếu chủ site quên cập nhật `robots.txt` hoặc không dùng `noindex`**, các trang đáng lẽ riêng tư vẫn bị đánh chỉ mục và có thể tìm thấy. Rò rỉ ở đây thực chất là *lỗi cấu hình*; tester chỉ khai thác thứ đã vô tình bị công khai.

**Hai hướng khai thác:**
- **Trực tiếp (direct):** tìm trong chỉ mục của engine và bản *cache* của nó.
- **Gián tiếp (indirect):** moi thông tin từ forum, newsgroup, trang đấu thầu… nơi nhân viên vô tình để lộ (vd ai đó hỏi trên diễn đàn kèm đoạn cấu hình).

---

## 2. Cần tìm những gì

Nhận diện thông tin thiết kế/cấu hình nhạy cảm bị lộ *trực tiếp* (trên site của tổ chức) hoặc *gián tiếp* (qua bên thứ ba). Cụ thể:
- Sơ đồ & cấu hình mạng;
- Bài đăng / email cũ của admin hoặc nhân sự chủ chốt;
- Quy trình đăng nhập & định dạng username;
- Username, mật khẩu, khóa riêng (private key);
- File cấu hình bên thứ ba / cloud;
- Thông báo lỗi để lộ thông tin;
- Ứng dụng **không công khai** (dev, test, UAT, staging).

---

## 3. Bộ công cụ (4 nhóm)

### 3.1 Dùng NHIỀU search engine (đừng chỉ Google)
Mỗi engine crawl vào thời điểm khác, thuật toán khác, chỉ mục khác → cùng một truy vấn cho kết quả khác nhau.

| Engine | Đặc điểm |
|---|---|
| Google | phổ biến nhất, hỗ trợ nhiều *search operator* |
| Bing (Microsoft) | phổ biến thứ 2, hỗ trợ từ khoá nâng cao |
| Baidu | engine lớn nhất Trung Quốc |
| DuckDuckGo | chú trọng riêng tư, gộp nhiều nguồn, hỗ trợ cú pháp |
| Common Crawl | kho dữ liệu crawl web *mở*, ai cũng phân tích được |
| Wayback Machine | thư viện ảnh chụp *lịch sử* các trang web |
| Shodan / Censys | *khác loại* — engine cho hạ tầng/dịch vụ/chứng chỉ (xem 3.4) |
| binsearch.info | niche: tìm trong Usenet newsgroup nhị phân |

### 3.2 Search operators (bộ lọc để nhắm trúng)
Mỗi operator lọc theo một trục; ghép nhiều lọc = khoanh vùng rất hẹp. Dạng chung: `operator:query`.

| Operator | Lọc theo | Ví dụ |
|---|---|---|
| `site:` | tên miền | `site:owasp.org` |
| `inurl:` | chuỗi trong URL | `inurl:admin` |
| `intitle:` | tiêu đề trang | `intitle:"login"` |
| `intext:` / `inbody:` | nội dung trang | `intext:"internal use only"` |
| `filetype:` | loại file | `filetype:pdf` |

Toán tử chung: `"..."` (khớp cụm chính xác), `-` (loại trừ), `OR`, `*` (đại diện).
Ví dụ ghép chuỗi:
- `site:example.com filetype:pdf` -> mọi PDF trên domain;
- `site:example.com inurl:login` -> các trang đăng nhập;
- `site:example.com -www` -> lộ ra subdomain khác;
- `intitle:"index of"` -> trang liệt kê thư mục mở.

### 3.3 Google Dorking & GHDB
"Dorking" = ghép operator khéo để tìm *đúng* loại file/thông tin nhạy cảm (dùng được với mọi engine hỗ trợ operator).
- **Google Hacking Database (GHDB):** kho dork phân loại sẵn — file chứa mật khẩu, thư mục nhạy cảm, thông báo lỗi, server dính lỗi, footholds…
- **DorkGPT:** dịch câu tiếng Anh thường -> cú pháp dork.

### 3.4 Shodan & Censys — "search engine cho hạ tầng"
Không index *trang web*, mà tự **quét Internet**, kết nối cổng mở, thu *banner/dịch vụ/phiên bản/chứng chỉ TLS*, rồi cho tra cứu.
- Tìm ra dịch vụ mà search engine thường không thấy (database, camera, RDP, panel quản trị lộ ra).
- **Chứng chỉ TLS -> subdomain:** trường *Subject Alternative Names* trong cert liệt kê nhiều domain/subdomain.
- Censys: gói community miễn phí (giới hạn credit). Shodan: gói free giới hạn + trả phí.

### 3.5 Kho lịch sử & cache
- **Wayback Machine** (`web.archive.org/web/*/<url>`): xem ảnh chụp *lịch sử* trang từ 1996 -> thấy được cả nội dung/đường dẫn cũ đã gỡ.
- **Common Crawl:** lọc URL từ kho crawl mở thay vì tự crawl.
- **archive.ph (archive.today), CachedView:** chụp/xem bản lưu theo yêu cầu hoặc gộp nhiều nguồn (thay cho toán tử `cache:` của Google đã bị gỡ).

### 3.6 OSINT correlation — Maltego
Công cụ *phân tích liên kết* dạng đồ thị: thả một thực thể (vd `example.com`) -> chạy *transform* (mỗi transform gọi một nguồn và thêm node liên quan: DNS->IP->dải mạng->email->tổ chức) -> vẽ ra bản đồ quan hệ. Có Community Edition miễn phí (giới hạn).

---

## 4. Remediation (phía phòng thủ)
- Cân nhắc độ nhạy cảm của thông tin thiết kế/cấu hình **trước khi** đăng lên mạng.
- **Rà soát định kỳ** những gì đã lỡ công khai.

---

## 5. Điểm cần nhớ
- Đây là kỹ thuật recon **thụ động** điển hình nhất: mọi thông tin đến từ *bên thứ ba*, không chạm mục tiêu.
- 4 nhóm công cụ: (1) nhiều search engine + operators, (2) Dorking/GHDB, (3) Shodan/Censys cho hạ tầng, (4) Wayback/Common Crawl/archive cho lịch sử — cộng Maltego để nối các mảnh.
- Rò rỉ = lỗi cấu hình của chủ site (quên `robots.txt`/`noindex`), không phải "hack".