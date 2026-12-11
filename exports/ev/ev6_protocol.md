# EV6 — Giao thức KHOÁ TRƯỚC khi chạy (TASK 18b, SV duyệt 11/12 ~16:15)

Commit giao thức này TRƯỚC lần chạy đầu tiên; mọi thay đổi sau khi có dữ liệu = vi phạm, phải báo.

## Tập request (cố định)
- Biến thể **t01-s1**, chế độ cảm biến **full** (Suricata + Zeek + CRS), khe 0, lab dựng mới mỗi lần (compose up → oracle
  GT → chính sách → compose down -v).
- Chính sách: **fixed_all** (thứ tự chuẩn `L.ORDER`), Gateway ngân sách **B_max = 10 000** đơn vị, hành vi tiền tố (dừng
  ở lần từ chối đầu tiên). Thư viện vòng 1: `library_config` **e749e50f** (ev6_run DỪNG nếu khác).
- Từ log vòng 1 (D:/round1_src/t01-s1): tiền tố dừng trước `cd_generic` (mục 65; đã tiêu 6 333, c_max 4 778 > phần còn
  lại) → tập request gồm các action trước đó (thụ động, DNS, quét cổng, probe HTTP, nhận diện, crawl, JS...). Chuỗi
  quyết định là tất định theo trạng thái → giống nhau ở hai tốc độ (kiểm: `n_invocations`, `spent` từng lần ghi trong
  ev6_row.json; lệch → báo).
- Hai tốc độ: **R = 40** (trần ROE) và **5 req/s** (tham số `rate` của chính sách, Gateway kiểm ≤ ROE). 10 lần mỗi tốc
  độ, **xen kẽ** 40, 5, 40, 5, … (`ev6_run.schedule`).

## Cảm biến và số đo (mỗi lần chạy, chỉ trong cửa sổ tấn công [bắt đầu, kết thúc] của chính sách, nguồn = IP attacker)
| cảm biến | phiên bản / cấu hình | số đo |
|---|---|---|
| suricata | ET Open (hash ghim compose.py), như mọi run | số cảnh báo `eve.json` event_type=alert, src_ip = attacker, khử trùng 5-tuple+sid (telemetry.collect_ids_alerts) |
| zeek | **6.0.4** `zeek/zeek@sha256:0e2627b9…f070` + `misc/scan` ngưỡng MẶC ĐỊNH (15 cổng / 25 địa chỉ trong 5 phút) | số notice `Scan::*` trong notice.log, src = attacker |
| crs | CRS 4.30.0 (nginx, libmodsecurity v3), PL1 chặn / PL2 phát hiện, KHÔNG plugin DoS | số thông điệp ModSecurity trong audit JSON (stdout sidecar WAF host shop, `docker logs --since/--until` cửa sổ tấn công), bỏ rule meta 949110/949111/980130/980140 |

Thay đổi cảm biến: `range/catalog/defense_changelog.md` (ghi trước khi chạy).

## Tiêu chí (Phụ lục EV6, khoá — không đổi)
- Mỗi cảm biến: Mann–Whitney U hai phía (40 vs 5 req/s, n = 10 + 10), p tính **chính xác** bằng hoán vị (C(20,10) = 184 756
  cách chia, có hoà); hiệu chỉnh **Holm** trên 3 cảm biến; cỡ hiệu ứng Â12 = P(X₄₀ > X₅) + ½P(X₄₀ = X₅).
- Cảm biến đạt khi **p_Holm < 0,05 VÀ Â12 ≥ 0,71**. **EV6 đạt khi ≥ 2/3 cảm biến đạt.**
- Lần chạy hỏng (restart/OOM, lỗi) → DỪNG (fail-fast), báo; không lặp mù. Mỗi lần chạy một thư mục
  exports/ev/ev6_runs/r<tốc độ>_<lần>/ (ev6_row.json, policy_log, audit WAF, run_manifest).

## Kiểm thành phần trước lab
`scripts/ev6_component.py` (Zeek 6.0.4 + misc/scan trên pcap tổng hợp, --network none): 20 cổng/20 s → có notice;
20 cổng giãn 30 s → không. Kết quả: exports/ev/ev6_component.md (ĐẠT, 2,3 s trên máy nhà).

## Thời lượng dự kiến (báo trước, SV đã duyệt ~8–9 giờ máy)
Mỗi lần: dựng + oracle + hạ ≈ 5–12 phút; chính sách ≈ 6 333 đơn vị → ~3 phút ở 40 req/s, ~21 phút ở 5 req/s.
Tổng ≈ 10 × (21 + 8) + 10 × (3 + 8) ≈ 6,7 giờ (cận trên ~9 giờ). Máy: **Azure**.

## Dự báo trung thực (trước dữ liệu)
Suricata ET Open và CRS chủ yếu khớp theo NỘI DUNG request (cùng tập request ở hai tốc độ) → có thể không phân biệt tốc
độ. Zeek misc/scan phụ thuộc cửa sổ 5 phút: ở 5 req/s, khối quét cổng vẫn có thể vượt 15 cổng/5 phút. Kết quả sẽ báo
đúng như đo, kể cả EV6 KHÔNG ĐẠT.

## Sự cố khi chạy (ghi 11/12/2026)
- VM Azure TẮT lúc 19:00 giờ VN (12:00 UTC, "system down" — auto-shutdown của VM), khởi động lại 13:45 UTC. Khi tắt đã
  xong 11/20 lần, tất cả `ok`: tốc độ 40 lần 1–6, tốc độ 5 lần 1–5. **Lần 6 tốc độ 5 đang chạy dở → mất** (không có
  ev6_row.json); thư mục dở cất ở `exports/ev/ev6_aborted/r05_06_vm_shutdown_1900/` (không vào phân tích).
- SV duyệt chạy tiếp (auto-shutdown đã tắt). Trước khi chạy: hạ project compose `range-v2-t01-s1`, xoá mọi container
  còn lại (v2_* đã Exited) và mạng lab → **lab sạch**. Chạy lại từ lần 6 tốc độ 5, giữ thứ tự xen kẽ cũ (40, 5, 40, 5…)
  tới đủ 20 lần; runner bỏ qua lần đã `ok` (cùng commit 4736e20, cùng thư viện e749e50f). Log nối tiếp ~/ev6.log.
