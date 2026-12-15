# Thời điểm CHẠY hiệu chuẩn @8c5fa25 so với lượt pilot đầu tiên (TASK 37a mục 7, bổ sung)

Nguồn: nhật ký run, không phải thời điểm commit. "Bắt đầu" là giờ trong tên thư mục dựng (`build/<v>@<chế độ>-<UTC>`), "phát request" là giây đầu tiên bộ bắt gói thấy request, "kết thúc" là `finalized_at` trong `run_manifest.json`. Mọi giờ là UTC+7. Không sửa lịch sử git.

| Máy | Hiệu chuẩn @8c5fa25: bắt đầu → phát request → kết thúc | Lượt pilot đầu tiên: bắt đầu → phát request | Lượt pilot cuối kết thúc | Hiệu chuẩn so với pilot |
|---|---|---|---|---|
| may-nha | 14/12 18:53:50 → 19:03:02 → 19:55:10 | 13/12 02:27:51 → 02:29:52 (t01-s1 best_fixed_dev) | 14/12 02:15:04 | **SAU**: khoảng 40 giờ sau lượt đầu, khoảng 17 giờ sau lượt cuối |
| azure | 14/12 11:00:51 → 11:10:30 → 12:00:09 | 13/12 02:18:54 → 02:20:57 (t01-s2 best_fixed_dev) | 14/12 02:19:14 | **SAU**: khoảng 33 giờ sau lượt đầu, khoảng 9 giờ sau lượt cuối |
| azure2 | 14/12 10:35:36 → 10:45:01 → 11:34:11 | không chạy pilot; lượt bổ sung đầu tiên (32b) 14/12 12:20:58 | — | TRƯỚC lượt đo đầu tiên của máy |
| azure3 | 14/12 10:35:38 → 10:45:05 → 11:34:12 | không chạy pilot; lượt bổ sung đầu tiên (32b) 14/12 12:21:58 | — | TRƯỚC lượt đo đầu tiên của máy |

## Lần hiệu chuẩn gần nhất TRƯỚC pilot

| Máy | Phát request → kết thúc | Commit | Băm thư viện |
|---|---|---|---|
| may-nha | 12/12 02:29:56 → 03:21:01 | 3f56005c | a6c9576f |
| azure | 12/12 02:30:52 → 03:20:29 | ba2dbea9 | a6c9576f |

Hai lần này dùng chung băm thư viện a6c9576f. Pilot dùng 6f995179. Giữa hai băm là thay đổi xử lý 429 (3afbe59, 12/12 10:06), không hiệu chuẩn lại trước pilot theo quyết định SV 280328f (12/12 10:14).

**Kết luận.** Với đúng phiên bản thư viện của pilot, cả hai máy chạy pilot đều được hiệu chuẩn SAU khi pilot đã chạy xong. Thứ tự theo giờ chạy khớp với thứ tự commit. Phép hiệu chuẩn này đạt và có giá trị xác nhận về sau, không phải điều kiện chặn đã qua trước pilot.

## Tệp nguồn (16 ký tự đầu sha256 của run_manifest.json)

| Lượt | Tệp | sha256 |
|---|---|---|
| Hiệu chuẩn may-nha @8c5fa25 | `exports/calib/may-nha` (results/may-nha-calib-8c5fa25) | 0dbd109d12dffc96 |
| Hiệu chuẩn azure @8c5fa25 | `exports/calib/azure` (results/azure-calib-8c5fa25) | 58e82686b1621279 |
| Hiệu chuẩn azure2 @8c5fa25 | `exports/calib/azure2` (results/azure2-calib) | fa27b2d46be6a4b2 |
| Hiệu chuẩn azure3 @8c5fa25 | `exports/calib/azure3` (results/azure3-calib) | 8e92a399a811a44c |
| Pilot đầu tiên, may-nha | `exports/p7/runs/t01-s1/best_fixed_dev` | 6ac26a2e711a8695 |
| Pilot đầu tiên, azure | `exports/p7/runs/t01-s2/best_fixed_dev` | 6e281193c3bce1c6 |
