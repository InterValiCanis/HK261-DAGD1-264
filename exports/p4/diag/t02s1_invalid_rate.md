# t02-s1 (Oracle, vòng 1 @ceab0b3): invalid_rate — tái hiện offline + thống kê

## Lỗi lab
- Action #155 `nuclei_exposure_info` @ `http://digest.example.lab:8080` (Ghost): net_max_1s = **82** > ngưỡng Nuclei 81
  (2R+1, ngoại lệ đã khoá). worker 41, client 40, clock_steps 0, kernel_drops 0. Run đủ (macro 0,7146) nhưng invalid_rate
  -> fail-fast dừng hàng đợi Oracle.
- Hình dạng (lib_log #155): 368 đơn vị = 366 HTTP qua proxy + 2 gói DNS; 46 s; khoảng cách: 70 < 1 ms, 273 trong 1-5 ms
  -> Nuclei phát theo CỤM (-rl 40 cửa sổ CỐ ĐỊNH).

## Tái hiện offline (tests/test_t02s1_invalid_rate.py, qua reconf.lib.ratecheck)
| chuỗi tổng hợp | max cửa sổ trượt 1 s | so với ngưỡng 81 |
|---|---|---|
| cụm 40 HTTP + cụm 40 HTTP cách 0,95 s + 2 DNS giữa 2 cụm | **82** | invalid (đúng lab) |
| như trên, 1 DNS | 81 | đạt |
| như trên, 0 DNS | 80 | đạt |
| 2 cụm cách 1,05 s + 2 DNS | 42 | đạt |
=> Không phải Nuclei vượt -rl: 2 cụm của cửa sổ cố định (80) cộng DNS của chính Nuclei rơi vào cùng cửa sổ trượt; ngưỡng 2R+1
chỉ chừa 1 đơn vị.

## Thống kê net_max_1s mọi lần gọi Nuclei (lib_log, vòng 0 + vòng 1 đã có)
| nguồn | số lần gọi Nuclei | ≤ 79 | 80 | 81 | 82 |
|---|---|---|---|---|---|
| vòng 0 (8 biến thể, exports/p4/t0[1-4]-s[1-2]) | 182 | 125 | 57 | 0 | 0 |
| vòng 1 máy nhà (t01-s1, t01-s2, t03-s1) | 60 | 37 | 23 | 0 | 0 |
| vòng 1 Azure (t04-s1) | 46 | 42 | 4 | 0 | 0 |
| vòng 1 Oracle (t02-s1) | 20 | 9 | 10 | 0 | 1 |
| **tổng** | **308** | 213 | 94 | 0 | **1** |
- 94/308 lần gọi (31 %) chạm đúng 80 (2 cụm trong một cửa sổ) - phổ biến; chỉ khi thêm DNS của Nuclei rơi vào cửa sổ đó mới
  vượt. Ước lượng xác suất lặp lại cho một lần gọi ≈ 1/308 (≈ 0,3 %); một run t02 có ~20 lần gọi Nuclei -> ≈ 6 %/run
  (thô, giả định độc lập; DNS chỉ xảy ra khi Nuclei phải phân giải tên - không có ở origin IP literal).

## Hướng (TASK 11)
- 11c: chạy lại t02-s1 một lần trên máy rảnh đầu tiên (cùng library_config_sha256 + allowlist); lần chạy lại cũng invalid -> DỪNG.
- 11d (ĐÃ LÊN LỊCH, thư viện kế tiếp cùng -pc 1): tránh DNS của Nuclei rơi vào cửa sổ cụm (phân giải trước / hosts tĩnh /
  -rl thấp hơn). Ngưỡng 81 KHÔNG đổi.
