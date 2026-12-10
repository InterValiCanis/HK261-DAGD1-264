# Lưu trữ nguyên trạng: t04-s1, R = 40, trước khi đổi sniffer sang dấu thời gian kernel

Không xoá, không ghi đè thư mục này. Chạy lại (nếu có) ghi vào `exports/p4/reruns/t04-s1_<thời điểm>/` và
`exports/p4/reruns.json`; `p4_report` hiển thị hai bản cạnh nhau.

## Trạng thái
- **Đo trần hợp lệ, chờ đo lại tốc độ** (`rate_verified = false` trong `exports/p4/variants.json`).
- Đây là số đo trần CHÍNH THỨC của t04-s1 (quyết định P4: không chạy lại trong lô hiện tại).

## Lý do lưu trữ
Run chạy TRƯỚC khi có biểu đồ tốc độ theo giây và trước khi sniffer dùng dấu thời gian kernel. Các action của
worker đo phía mạng 42–44/s (ngưỡng R+1 = 41) trong khi phía client đo đúng 40/s; nghi do sai số đo (sniffer ghi
`time.time()` lúc đọc gói từ buffer, gói đọc theo lô bị dồn dấu thời gian; chưa loại SYN phát lại). File sự kiện
sniffer đã xoá theo chính sách lưu trữ (a) nên KHÔNG kiểm lại được.

| action (worker) | số lần > 41 | max cửa sổ 1 s phía mạng |
|---|---|---|
| cd_generic | 7 | 42, 42, 43, 43, 44, 44, 44 |
| dns_brute_large | 1 | 44 |
| cd_backup_config | 1 | 42 |
| cd_tech_specific | 1 | 42 |

Phía client (bucket worker, 1 token): max 40/s mọi action. Nuclei: 79–80/s phía mạng (ngoại lệ đã khai báo,
ngưỡng 2R+1 = 81 → đạt).

## Cấu hình đã chạy
- Commit: `26fb6fcac2b00108e7d02169376f19f33a6122bd` + thay đổi chưa commit của nhánh `range-v2` tại thời điểm
  chạy (được commit trong lô "kernel-timestamp rate check..."). Sau run chỉ sửa: `scripts/bridge_sniffer.py`
  (dấu thời gian kernel), `reconf/lib/runner.py` + `reconf/lib/ratecheck.py` (bỏ trùng SYN phát lại, ngưỡng),
  `reconf/lib/storage.py` (biểu đồ theo giây), `scripts/p4_run.py`, `scripts/p4_ceiling_check.py` (lỗi query route).
- manifest_sha256: `684a067faa58282cde8f7fb26a6b601220a5827ee7dbf5b153f885acf5bd871b`
- catalog (`range/catalog.yaml`) sha256: `8be690330c6820066a5d3b18a26401b15661ebc2909131c2e3fe667f885a850b`
- bộ sinh (`range/gen/v2/**/*.py` + `range/gen/compose.py`, 8 file, băm cây): `de5e80a86b90d5fb9972b4be597f8acddf7fef92b167ae964b4c9dc32eaa4d11`
- thư viện: `library_config_sha256 = 6d2ddd44411c73ce4e3b3a4999e758f63265a6953cbab41f15c674dc94874e6d`, R = 40
- chế độ: `full` (Suricata + Zeek), khe 0
- Nuclei: `projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb`,
  cờ `-dr -ni -retries 0 -duc -jsonl -silent -nc -timeout 5 -no-mhe -rl 40 -c 1 -bs 1`
- sniffer: dấu thời gian cũ (`time.time()` lúc đọc, 3 chữ số thập phân), sha256 `c670cb890e9a44cffa409d092a5c505cedd0699cf2313a11028b7365bf99a76f`,
  bản dựng lại trong `code/bridge_sniffer_used.py`.

## Kết quả
- status ok; restart 0, OOM 0 mọi container (kể cả range_ids, range_zeek); dọn sạch.
- C_lib = 223800 ≤ Σc_max 240881, 0 vi phạm chi phí; env_fault 0.
- Trần macro (GT chính) 0.8378, relaxed 0.832.
- Wall-clock: thư viện 6299.0 s; khởi động 36.6 s; dọn (chưa đo ở run này).
- p4_ceiling_check: 27/27 đạt (sau khi sửa lỗi route có query của script kiểm, xem `ceiling_check_t04-s1.md`).

## Nội dung
- `out/`: output đã nén zstd (13 file, 39.9 MB: eve/fast/stats Suricata, log Zeek, access log proxy)
  + `suricata/logs/suricata.log`. KHÔNG gồm `secrets.json`, khoá CA, bộ luật Suricata.
- `run_manifest.json` (sha256 từng file, số đếm sự kiện sniffer), `variants_row.json`
- `gt.json`, `gt_relaxed.json`, `gt_audit.jsonl`, `coverage_oracle.json`, `lib_result.json`, `lib_log.jsonl`,
  `attacker_facts.json` (không có `prefix.json`: run không có test tiền tố)
- `ceiling_check_t04-s1.{json,md}`, `diag_confirm_t04-s1.{json,md}`

## Chạy lại một bước (CHỈ khi được yêu cầu)
```
python scripts/p4_run.py lib t04:1 --mode ceiling --slot 0
```
Dùng cấu hình đã băm hiện tại (`library_config_sha256` in trong kết quả). Vì thư mục này tồn tại, `p4_run`
tự ghi kết quả mới vào `exports/p4/reruns/t04-s1_<thời điểm>/` + một dòng trong `exports/p4/reruns.json`;
`exports/p4/t04-s1/`, dòng t04-s1 của `variants.json` và thư mục lưu trữ này không bị đụng tới.
