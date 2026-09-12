# WSTG-INFO-07 — Map Execution Paths Through Application

- **Chuẩn:** OWASP WSTG · mục *Information Gathering*
- **Loại recon:** chủ động — spider/duyệt ứng dụng để dựng bản đồ luồng
- **Mục tiêu:** hiểu **cấu trúc + luồng chính (workflow)** của app và **đo độ phủ (code coverage)** trước khi test.

> **Ý chính:** Phải nắm "bản đồ" cách app vận hành thì mới test kỹ được. Khác INFO-06 (tìm *điểm vào*), INFO-07 vẽ *cách app chảy qua các đường đi* và đo *đã phủ được bao nhiêu*.

---

## 1. Vấn đề của black-box
- Không thấy code; test *mọi* đường đi thì tốn thời gian khủng khiếp.
- Hoà giải: **ghi lại** đường đi nào đã phát hiện & đã test -> chứng minh độ phủ với chủ ứng dụng.

## 2. Ba cách tiếp cận đo độ phủ
| Cách | Nội dung | Lưu ý |
|---|---|---|
| **Path** | Test từng đường đi + phân tích tổ hợp (combinatorial) & giá trị biên (boundary) cho mỗi nhánh quyết định | Rất kỹ nhưng số đường đi **tăng cấp số nhân** với mỗi nhánh rẽ |
| **Data Flow / Taint Analysis** | Theo dõi biến gán từ tương tác bên ngoài (người dùng); map dòng chảy, biến đổi, cách dùng dữ liệu | Tập trung vào *dữ liệu* |
| **Race** | Test nhiều thực thể chạy đồng thời cùng thao tác một dữ liệu | Điều kiện tranh chấp |

- Chọn cách & độ sâu -> **thoả thuận với chủ ứng dụng**.
- Cách đơn giản: hỏi chủ app *lo ngại chức năng/đoạn code nào* và làm sao *chạm tới*.

## 3. Cách thể hiện độ phủ
- Bảng tính: ghi mọi link phát hiện khi **spider** (thủ công/tự động).
- Soi các *điểm quyết định* -> đếm số đường đi đáng kể.
- Tài liệu hoá: URL + mô tả + ảnh chụp.

## 4. Code Review
- **Gray/white-box** (được cấp thông tin/mã nguồn) -> đảm bảo độ phủ dễ hơn nhiều.
- Công cụ DAST có thể dùng agent trên web server để đo độ phủ cụ thể.

## 5. Automatic Spidering
- Công cụ tự động phát hiện URL/tài nguyên mới; bắt đầu từ danh sách URL gốc gọi là **seed** rồi lần theo link.
- Ví dụ ZAP:
  - **Spider** (thường);
  - **AJAX Spider** (cho app JS render động);
  - **OpenAPI Support** (nạp spec API để biết endpoint).

## 6. Công cụ & tham khảo
- Công cụ: **ZAP**; phần mềm bảng tính; phần mềm vẽ sơ đồ.
- Tham khảo: Code Coverage.

---

## 7. Điểm cần nhớ
- INFO-07 = bản đồ **luồng/đường đi** + **đo độ phủ**; INFO-06 = **điểm vào**.
- 3 cách đo phủ: **Path** (đường đi, bùng nổ tổ hợp) · **Data Flow/Taint** (theo dữ liệu) · **Race** (đồng thời).
- Black-box khó phủ hết -> quan trọng là **ghi lại & tài liệu hoá** những gì đã đi qua.
- Gray/white-box + code review + spider (Spider/AJAX/OpenAPI) giúp phủ tốt hơn.