# Giao thức GĐ2: cách báo recall endpoint trên held-out

SV chốt khoảng 13:5x ngày 16/12/2026. Nhãn: **bổ sung sau pilot, chốt trước mọi lượt trinh sát held-out**.
Tài liệu này bổ sung cho mục 4 (Chỉ số) của văn bản đăng ký trước GĐ2. Văn bản đó còn là bản nháp, chưa commit.

## 0. Đã biết gì khi chốt

- Chưa có lượt trinh sát nào vào t05, t06 và chưa có số recall held-out nào. Mới có: kiểm khởi động, canary, dựng GT (TASK 43).
- Đã biết cấu trúc GT held-out: Gitea chiếm phần lớn endpoint ở cả bốn biến thể, và hai mẫu đường dẫn nêu ở mục 3 rất rộng.
  Vì vậy bảng tách và phép độ nhạy dưới đây được đặt ra SAU khi biết cấu trúc GT, TRƯỚC khi biết kết quả.
- GT dùng để chấm là bản đã niêm phong của TASK 43 (mã băm ở `exports/ev/t43/t43.md`).

## 1. Số chính: gộp, như đã đăng ký

Recall endpoint held-out báo **gộp** trên mọi ứng dụng của biến thể. Recall macro và mọi kết luận về giả thuyết dùng số gộp này.
Bộ chấm, bộ chuẩn hoá và bộ khớp fact **không đổi**.

## 2. Bảng tách: Gitea / ngoài Gitea

- Chia các mục endpoint của GT theo ứng dụng sở hữu mục đó: Gitea, và mọi ứng dụng còn lại.
- Mỗi phần báo: số mục trúng / số mục GT của phần đó, và tỉ lệ. Dùng đúng kết quả khớp của số gộp, không khớp lại.
- Tổng tử số và tổng mẫu số của hai phần phải bằng số gộp; lệch thì dừng và báo.
- Báo cho mọi phương pháp, mọi mức B, từng biến thể, đặt cạnh số gộp.

## 3. Độ nhạy: bỏ hai mẫu rộng của Gitea

- Hai mẫu: `/{username}` và `/{username}/{reponame}`. Chúng khớp mọi đường dẫn một hoặc hai đoạn trên host Gitea nên có thể làm
  recall cao hơn thực tế.
- Cách tính: bỏ đúng hai mẫu này khỏi GT, chấm lại bằng cùng bộ chấm, báo recall endpoint gộp, phần Gitea và recall macro.
- Chỉ báo recall. Không tính lại precision ở phép này, vì fact chỉ khớp hai mẫu đó sẽ bị đếm nhầm là sai.

## 4. Ràng buộc

- Bảng tách và độ nhạy chỉ để mô tả. Chúng không thay số gộp và không dùng để quyết H1, H2, kể cả khi cho kết luận khác;
  nếu khác thì phải nêu rõ trong báo cáo.
- Không thêm cách chia hay phép bỏ mẫu nào khác sau khi đã xem kết quả held-out, trừ khi ghi nhãn "sau khi xem dữ liệu".

## Nhật ký sửa

- 16/12/2026: bản đầu.
