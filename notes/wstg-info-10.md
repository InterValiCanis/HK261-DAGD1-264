# WSTG-INFO-10 — Map Application Architecture

- **Chuẩn:** OWASP WSTG · mục *Information Gathering*
- **Loại recon:** chủ động (network scan, probing, timing) + gray/white-box (tài liệu/phỏng vấn)
- **Mục tiêu:** dựng **bản đồ kiến trúc** — các thành phần hạ tầng tạo nên app và cách chúng tương tác/ảnh hưởng bảo mật.

> **Ý chính:** Đây là mục "tổng hợp bức tranh lớn": gom mọi thứ đã thu thập thành một sơ đồ kiến trúc (proxy, web server, app server, DB, LDAP, firewall, load balancer) trước khi rà cấu hình sâu. Chỉ *một* lỗ hổng có thể phá cả hạ tầng -> phải biết hạ tầng gồm gì.

---

## 1. Hai mức độ kiến trúc
- **Đơn giản:** một server chạy cả app + xác thực (vd app PHP nhỏ).
- **Phức tạp** (vd ngân hàng online): reverse proxy + web server front-end + application server + database/LDAP, thường **chia vùng mạng (network zone)** ngăn bởi firewall để *cô lập* khi một thành phần bị chiếm.

## 2. Cách lấy thông tin
- **Gray/white-box:** dev cấp tài liệu/phỏng vấn -> dễ.
- **Black-box (blind):** giả định ban đầu 1 server, rồi từ kết quả test khác **suy dần** thành phần, chất vấn giả định, **mở rộng bản đồ**.

## 3. Chất vấn từng thành phần (blind)

### Firewall?
- Network scan: cổng bị *lọc ở biên* (không phản hồi / ICMP unreachable) hay *nối thẳng Internet* (RST cho cổng không mở)?
- Sâu hơn: stateful hay ACL router? cấu hình? bypass được? có phải WAF đầy đủ?

### Reverse proxy / WAF?
- Nhìn banner server (đôi khi lộ thẳng).
- So phản hồi *thực tế* vs *mong đợi*: trả 404 cho trang không tồn tại nhưng trả *lỗi khác* cho request kiểu tấn công -> có proxy/WAF lọc ở giữa.
- Server *khai* method (kể cả TRACE) nhưng gọi thì lỗi -> có gì đó chặn.
- Đôi khi hệ phòng thủ tự lộ (vd trang lỗi mod_security).

### Proxy-cache?
- Reverse proxy làm cache tăng tốc. Phát hiện qua server header, hoặc **đo thời gian**: request lẽ ra được cache -> so lần đầu vs các lần sau.

### Load balancer?
- Phân 1 cổng TCP/IP tới nhiều server (round-robin, theo tải...).
- Phát hiện: gửi **nhiều request rồi so kết quả** xem có tới cùng server không.
  - qua header `Date` (nếu đồng hồ server lệch);
  - qua header/cookie balancer chèn (vd cookie tiền tố `BIGipServer` của F5 BIG-IP).

### Application server?
- Thường dễ: tài nguyên do *app server* xử lý -> response header khác hẳn.
- Cookie kiểu app server (vd `JSESSIONID` của J2EE); hoặc tự viết lại URL để theo dõi session.

### Back-end xác thực (LDAP / DB / RADIUS)?
- Khó thấy từ ngoài (bị app che).
- **Database:** đoán khi duyệt app — nội dung động sinh "on the fly" -> chắc từ DB; dùng *id dạng số* khi duyệt -> gợi ý DB.
- Trong blind test, thông tin DB thường chỉ lộ khi *có lỗ hổng* (exception handling kém, SQL injection).

---

## 4. Điểm cần nhớ
- INFO-10 = **tổng hợp** mọi thứ đã thu thập thành **sơ đồ kiến trúc** (proxy/web/app/DB/LDAP/firewall/LB).
- Blind: bắt đầu từ giả định đơn giản -> suy & mở rộng dần theo bằng chứng.
- Nhiều thành phần lộ mình qua *hành vi* (header, cookie, mã lỗi khác thường, thời gian phản hồi, sự bất nhất giữa các request) chứ không khai thẳng.
- Back-end (DB/LDAP) khó thấy nhất từ ngoài — thường chỉ lộ khi có lỗ hổng.