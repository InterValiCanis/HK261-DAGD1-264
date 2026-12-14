# Demo CLI `python -m reconf` (TASK 30f, D11/D13)

Máy nhà (`RECON_MACHINE_ID=may-nha`), 14/12/2026 (giờ UTC), sau khi pilot P7 xong hết.
Code thư viện, Gateway và runner: `--lib-root D:/wt_r2fix`. Đây là worktree tách riêng, ở đúng commit pilot `8c5fa25`, nên demo không ghi đè run pilot. CLI và bộ chấm GT v3 lấy từ `range-v2`.
Lab cô lập như pilot: mạng `--internal`, attacker không có route mặc định, Gateway có ngân sách cứng, có audit, R = 40.

Chuẩn bị môi trường:

```
set PYTHONPATH=src
set RECON_MACHINE_ID=may-nha
```

## 1. Kiểm ROE (không dựng lab)

```
python -m reconf --lib-root D:/wt_r2fix validate-roe --variant t01-s1
```

Kết quả: `"ok": true`, exit 0. Các mục kiểm:
- host mục tiêu nằm trong ROE;
- domain nằm trong ROE;
- IP loại trừ nằm ngoài phạm vi;
- nguồn thụ động có khai báo;
- 8.8.8.8 và example.com bị từ chối (deny-by-default);
- trần tốc độ R = 40.

Log: [logs/01_validate_roe.json](logs/01_validate_roe.json).

## 2. Chạy khô (dry-run)

```
python -m reconf --lib-root D:/wt_r2fix run --variant t01-s1 --policy greedy_static --budget 1000 --dry-run
```

Lệnh này dựng Gateway với B = 1000 rồi gọi `gw.execute(..., dry_run=True)` cho mọi ứng viên ban đầu theo `L.ORDER`. Runner được thay bằng hàm sẽ báo lỗi nếu bị gọi.

Kết quả:
- 5 ứng viên: 3 `ok` (được phép, **không thực thi**), 2 `budget_exceeded`;
- không container nào chạy (`docker ps` rỗng);
- `kill_switch_active: false`.

Log: [logs/02_dry_run.json](logs/02_dry_run.json).

## 3. Run thật: t01-s1, greedy_static, B = 1000

```
python -m reconf --lib-root D:/wt_r2fix run --variant t01-s1 --policy greedy_static --budget 1000
```

CLI gọi `scripts/p7_run.py greedy_static t01:1 --B 1000` trong lib-root. Hạ tầng giống pilot: dựng lab, oracle GT, cảm biến, Gateway, chấm điểm, `run_manifest`.

Kết quả:
- exit 0, 242 s;
- `status ok`, spent 915 / 1000;
- macro theo GT cũ 0,4514. **Trùng đúng run pilot cùng ô** (spent 915, macro 0,4514).

Log: [logs/03_run_greedy_B1000.txt](logs/03_run_greedy_B1000.txt). Artefact: [runs/greedy_static_B1000/](runs/greedy_static_B1000/).

## 4. Chấm theo GT v3

```
python -m reconf score --run-dir D:/wt_r2fix/exports/p7/runs/t01-s1/greedy_static_B1000
```

Kết quả:
- macro GT v3 = 0,4968, micro 0,2174, K_eff = 6;
- bằng đúng điểm của run pilot (chấm cùng lệnh trên `results/may-nha-pilot-20261212`).

Log: [logs/04_score.json](logs/04_score.json).

## 5. Run bị dừng giữa chừng bằng kill switch

Kịch bản: chạy `fixed_all` (tiền tố, B = 10000). Khi `policy_log.jsonl` có 15 lần gọi thì gọi lệnh kill. Chờ run kết thúc, rồi gỡ kill.

```
python -m reconf --lib-root D:/wt_r2fix run --variant t01-s1 --policy fixed_all     (nền)
python -m reconf --lib-root D:/wt_r2fix kill --variant t01-s1                       (khi đủ 15 lần gọi)
python -m reconf --lib-root D:/wt_r2fix kill --variant t01-s1 --clear               (sau khi run kết thúc)
```

Dòng thời gian ([logs/05_kill_timeline.txt](logs/05_kill_timeline.txt)):

| UTC | sự kiện |
|---|---|
| 00:48:09 | bắt đầu fixed_all; build `t01-s1@full-20261214T004810` |
| 00:55:34 | log có 15 lần gọi → `reconf kill` tạo `build/t01-s1@full-20261214T004810/KILL` |
| ≈00:55:44 | lần gọi đang chạy (#15) kết thúc và được ghi. Action kế tiếp `ports_admin @10.10.0.68` (i = 16) bị Gateway từ chối với `decision: kill_switch` và được ghi vào chuỗi audit. Run dừng với `stop = kill_switch`, exit 0 |
| sau đó | `kill --clear` → `active: false` |

Kết quả:
- 16 lần gọi `ok`, spent 2175;
- `stop = kill_switch`;
- lab được dọn sạch (`clean: true`), không restart/OOM.

Gateway kiểm file KILL **trước mọi quyết định**. Không có lần gọi `ok` nào sau bản ghi `kill_switch`: lần gọi i = 16 không thực thi và không gửi gói nào.

Log run: [logs/05_run_fixed_all_killed.txt](logs/05_run_fixed_all_killed.txt). Artefact: [runs/fixed_all/](runs/fixed_all/).

Lưu ý:
- Kill switch **không cắt ngang** lần gọi đang chạy; nó chặn từ quyết định kế tiếp. Độ trễ là thời gian còn lại của lần gọi hiện tại, ở đây khoảng 10 s.
- Run dừng bằng kill **không phải run đo** và không thay số pilot.

## 6. Kiểm chuỗi audit

`AuditLog(policy_audit.jsonl).verify()`:
- greedy_static_B1000: **True**, 69 bản ghi, head `cd66ce06…`, khớp `audit_anchor` trong run.json.
- fixed_all (bị kill): **True**, 17 bản ghi; bản ghi cuối là `kill_switch`, head `e5b4ec25…`, khớp `audit_anchor`.

## Giới hạn tuyên bố

- Demo chạy đúng một biến thể dev (t01-s1) trên máy nhà. **Không** chạy gì vào held-out: CLI từ chối t05/t06 bằng code.
- Demo không tái lập toàn bộ pilot.
- `report` gọi lại các script báo cáo sẵn có; xem `python -m reconf report -h`.
