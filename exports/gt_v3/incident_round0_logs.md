# Sự cố: log thô vòng 0 trên máy nhà bị ghi đè (11/12/2026)

**Gì mất.** Log thô của các run vòng 0 (P4, commit 26fb6fca) nằm trong `build/<v>` (run_manifest `out` = build/<v>): log proxy
(`logs/proxy/access.log.zst`), Zeek (`zeek/logs/*.zst`), Suricata. Kiểm theo sha256 trong `exports/p4/<v>/run_manifest.json`:

| biến thể | commit run | file log mất (không còn bản khớp sha256) | còn khớp |
|---|---|---|---|
| t01-s1 | 26fb6fca | 9: logs/proxy/access.log.zst, zeek/logs/conn.log.zst, zeek/logs/dns.log.zst, zeek/logs/files.log.zst, zeek/logs/http.log.zst, zeek/logs/packet_filter.log.zst … | 0 |
| t01-s2 | 26fb6fca | 9: logs/proxy/access.log.zst, zeek/logs/conn.log.zst, zeek/logs/dns.log.zst, zeek/logs/files.log.zst, zeek/logs/http.log.zst, zeek/logs/packet_filter.log.zst … | 0 |
| t02-s1 | 26fb6fca | 1: logs/proxy/access.log.zst | 0 |
| t02-s2 | 26fb6fca | 1: logs/proxy/access.log.zst | 0 |
| t03-s1 | 26fb6fca | 9: logs/proxy/access.log.zst, zeek/logs/conn.log.zst, zeek/logs/dns.log.zst, zeek/logs/files.log.zst, zeek/logs/http.log.zst, zeek/logs/packet_filter.log.zst … | 0 |
| t03-s2 | 26fb6fca | 9: logs/proxy/access.log.zst, zeek/logs/conn.log.zst, zeek/logs/dns.log.zst, zeek/logs/files.log.zst, zeek/logs/http.log.zst, zeek/logs/packet_filter.log.zst … | 0 |
| t04-s1 | (run luu tru) | 0 — log o exports/p4/archive/t04-s1_R40_pre-kernel-ts/out, KHONG mat | — |
| t04-s2 | 26fb6fca | 1: logs/proxy/access.log.zst | 0 |

Không tìm thấy bản sao khớp sha256 ở nơi khác trên D: (build/*@s*, D:/round1_src, exports/p4/archive).

**Vì sao.** `generate.build()` mặc định dựng vào `build/<v>` và XOÁ thư mục cũ (`safe_rmtree`) trước khi dựng. Driver
dựng GT v3 (`scripts/gt_v3_build.py`, 21c, 11/12 tối) gọi `gen.build(tid, seed, gt3=True)` không chỉ thư mục riêng →
16 lần dựng (8 biến thể × 2) trên máy nhà xoá `build/<v>` của run vòng 0. Kiểm thử trước đó không có ca "không đè
thư mục chứa log run khác".

**Hệ quả.**
- Vòng 0 theo GT v3 (21d) là bản **XẤP XỈ**: bộ lọc `gone` của A′ (dự đoán soft404 do lỗi bộ phân loại, cần log proxy
  vòng 0 qua `p4_fp_adjudicate.residual`) không tái lập được. Vòng 0 chấm trên dữ liệu đã commit (fact vòng 0 − fact
  `attacker_label = soft404` của `obs_<v>.json`, `verified_unlisted` như A′), kèm cột GT A′ vòng 0 trên CÙNG đầu vào.
- `scripts/p4_recompute_a2.py` và `p4_fp_adjudicate.py adjudicate` không còn chạy lại được cho các biến thể trên
  (KeyError khi thiếu log); số A′ đã báo (`exports/p4/diag/recompute_a2.json`, commit trước) vẫn nguyên, không bị ghi lại.
- Vòng 1 KHÔNG ảnh hưởng (log nằm ở `D:/round1_src/<v>/build`, nhánh results/*). Máy ảo không ảnh hưởng.

**Sửa (trước mọi lần chạy lab tiếp theo).** `generate.build` từ chối dựng đè thư mục có `run_manifest.json` hoặc log
`.zst` (`BuildDirInUse`); thư mục theo chế độ/lượt `build/<v>[@s<k>]@<tag>` (`run_tag` / `RECON_RUN_TAG`); driver gt3
dựng vào `build/<v>@gt3-runK`; `p4_run.one` mặc định `@<mode>-<UTC>` mỗi lần chạy. Test: `tests/test_build_dir_guard.py`.
Lưu ý dung lượng: mỗi lần chạy giữ thư mục riêng → cần dọn thủ công sau khi kết quả đã lên nhánh results/*.
