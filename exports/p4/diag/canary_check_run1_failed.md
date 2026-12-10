# P9: canary_check lần chạy lab 1 (t01-s1, khe 1) — TRƯỢT do lỗi script, chưa chạy lại

- **Kết quả:** `RuntimeError: khong healthy sau 600s`. Cả 7 endpoint đều trả `None`. Log ở `canary_check_run1_failed.log` (chỉ có trên máy, bị gitignore). Lab được dọn sạch: không còn container hay mạng `p9_*` / `*_s1`.
- **Nguyên nhân (tái hiện offline):**
  1. `run()` không khởi động container `prober` của khe.
  2. `pilot_v2.wait_healthy` luôn `docker exec` vào `v2_prober` (tên của khe 0), nên mọi lần dò trả `None`.

  Lỗi nằm ở script canary, không phải ở topology hay ứng dụng.
- **Sửa:**
  - khởi động `sl.c("prober")` trên mạng của khe;
  - dùng `p4_run.wait_healthy` (exec vào prober của khe đã cấu hình);
  - xoá prober trong bước dọn.

  Test `tests/test_canary_check.py::test_run_starts_slot_prober_before_health_wait` đã đạt.
- **Chưa chạy lại.** Nguyên tắc: lab trượt vì lý do mới thì dừng và báo, không tự lặp. Lần chạy xác nhận (1 lần) chờ yêu cầu.
- **Capability:** trong lúc chờ, đã kiểm tĩnh từ compose sinh ra và cờ `docker run`, xem `capability_static.md`.

- **Chạy xác nhận (2026-12-10, sau khi được duyệt): ĐẠT**, xem `canary_check.md`.
