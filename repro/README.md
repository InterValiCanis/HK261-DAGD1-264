# Tái lập một ô của pilot bằng một lệnh

Lệnh dưới đây dựng lab, chạy một chính sách trên một biến thể, chấm bằng GT v3 và in bảng so với số của pilot.

**Trạng thái:** đã chạy trọn một lần ngày 15/12/2026 trên VM azure4 (4 vCPU AMD, 16 GB, Ubuntu 24.04), ô mặc định, hết 14 phút: trùng pilot ở recall, chi phí, số lần gọi và cả 40 fact. Trước khi chạy đã xoá mọi image Docker, dùng clone, venv và thư mục dữ liệu mới; Docker và kho containerd có sẵn từ trước. Log và bảng so: `exports/kpi/repro_t37/`.

## Cần có

- Ubuntu 22.04 hoặc 24.04, 4 vCPU, 16 GB RAM, khoảng 40 GB đĩa trống, có `git` và quyền `sudo`.
- Toàn bộ nhánh của repo: `git fetch origin '+refs/heads/*:refs/remotes/origin/*'`. Script cần commit `8c5fa25` (mã pilot) và `50df12d` (GT v3).
- Thư mục `canon` chứa ba image tự build: minio, petclinic, caddy-ratelimit. Các image này không build lại được giống từng bit, nên phải lấy bản gốc từ tác giả (tạo bằng `scripts/export_canon_images.py`).
- Internet ở mức máy host, chỉ để tải image, wordlist và template. Container trong lab không có đường ra Internet.

## Chạy

```
bash repro/reproduce.sh --canon ~/canon
```

Mặc định: `t01-s1`, `greedy_static`, B = 1000. Đổi ô bằng `--variant`, `--policy`, `--budget`. Đã chuẩn bị máy rồi thì thêm `--skip-bootstrap`.

Trên máy chưa có Docker, bước 2 dừng hai lần và in việc cần làm: lần đầu sau khi cài Docker (đăng nhập lại để vào nhóm `docker`), lần hai nếu Docker chưa dùng kho image containerd (in sẵn lệnh sửa). Làm theo rồi chạy lại đúng lệnh trên. Nếu tải một image lỗi giữa chừng, chạy lại lệnh; image đã có sẽ được bỏ qua.

| Bước | Việc |
|---|---|
| 1 | Lấy mã pilot ra thư mục riêng `../recon-pilot-8c5fa25` và trích GT v3 |
| 2 | Cài Docker, tải image theo digest, kiểm hash wordlist và template, chạy test, kiểm lab không ra được Internet |
| 3 | Dựng lab, chạy chính sách qua Gateway, thu log, dọn lab |
| 4 | Chấm GT v3 và so với `exports/p7/pilot_summary.json` |

Kết quả mong đợi cho ô mặc định:

| t01-s1/greedy_static_B1000 | pilot |
|---|---:|
| macro GT v3 | 0.4968 |
| micro GT v3 | 0.2174 |
| chi phí (đơn vị) | 915 |
| số lần gọi | 43 |

Script cũng so tập fact (loại, giá trị) với lượt pilot và liệt kê từng fact thiếu hoặc thừa.

Ở bước 3, dòng JSON in `macro_main` (0.4514 ở ô mặc định). Số đó tính theo GT cũ; số để so là macro GT v3 ở bước 4.

Dòng cuối là `TRUNG pilot` (exit 0) hoặc `LECH pilot` (exit 1).

## Khi bị lệch

- Khi lặp lại 144 lượt tất định, 138 lượt trùng tuyệt đối với pilot. Sáu lượt còn lại lệch 1–3 đơn vị chi phí hoặc khác id bài viết WordPress; recall không đổi. Chi tiết: `exports/p4/diag/nondeterministic_sources.md`.
- Lệch recall là dấu hiệu bất thường. Kiểm lại hash mà bước 2 in ra trước tiên.

## Giới hạn

- Chỉ nhận biến thể dev đã đo (t01–t04, hạt giống 1–2). Script từ chối tập held-out.
- `best_fixed_dev`, `fixed_all`, `workflow_reproduced` và `passive_only` chạy một lần ở B = 10000; số ở B nhỏ hơn được cắt từ chính lượt đó. Với các chính sách này, dùng `--budget 10000`.
