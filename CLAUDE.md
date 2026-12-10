# CLAUDE.md — Hướng dẫn cho Claude Code (VS Code) — đồ án ĐACN GĐ1, nhánh `range-v2`

> Đặt file này ở **gốc repo** với tên `CLAUDE.md` (thay bản cũ tháng 10, bản cũ đã lỗi thời). Commit một dòng:
> `docs: refresh CLAUDE.md for range-v2 handoff`.
> Đọc kèm `notes/handoff/01-BOI-CANH-TOAN-BO.md` và `notes/handoff/05-VIEC-TIEP-THEO.md` (chép hai file đó vào `notes/handoff/`).

## Vai trò
Bạn là bên **thực thi**: code, Docker, range, test, git, chạy job trên máy Windows (máy tham chiếu) và hướng dẫn chạy trên
2 VM Linux (Azure: `azureuser@20.222.88.5`; Oracle: `ubuntu@129.221.185.58`). Quyết định phương pháp do người dùng
(cùng Claude chat) đưa qua prompt. Khi prompt mơ hồ hoặc mâu thuẫn với file này → hỏi, không tự quyết.

## Quy tắc bất biến
1. Lab cô lập: mạng Docker `--internal`, không route mặc định, DNS không forward; **không gói tin nào từ lab ra Internet**
   (kéo image/wordlist ở mức host được). Không publish cổng ra host.
2. Không khai thác, không thử đăng nhập/brute-force, không duy trì truy cập, không xoá dấu vết, không né phòng thủ thật.
   Nuclei: allowlist ghim hash, chỉ tech/exposure mức info, luôn `-ni`.
3. Không chạy hành động trinh sát nào vào ứng dụng held-out (t05, t06) khi chưa được yêu cầu rõ; held-out chỉ smoke test
   hạ tầng ở P6, không in recall.
4. **Commit: MỘT DÒNG, KHÔNG có dòng ghi công AI / Co-Authored-By / Claude.** Không commit lên `main` (main = v1 đóng băng,
   thẻ `gd1-v1-toyrange`). Kết quả máy đẩy lên `results/<machine_id>-*`, không merge vào range-v2.
5. Không dùng GT/manifest GT để dựng wordlist, thư viện hay quyết định của chính sách. Ở vòng mở rộng thư viện: không thêm
   wordlist mới; chỉ kỹ thuật chung; ghi `range/catalog/library_changelog.md`.
6. Không sửa ngưỡng/định nghĩa đã khoá (EV1–EV8, Q1–Q6, taxonomy U/M, R=40, α, lưới B, 12 baseline) khi không có prompt.
7. **Fail-fast & không lặp mù:** lab trượt vì lý do mới → DỪNG, báo. Mọi lỗi lộ trên lab phải có **kiểm thành phần**
   (`scripts/component_check.py`, container thật chạy riêng; mục tiêu ≤ 2 phút trên máy nhà; thời gian là cảnh báo;
   trần cứng 10 phút) hoặc test offline tái hiện TRƯỚC khi xin chạy lại.
8. Báo người dùng trước mọi việc chạy > 30 phút, kèm ước lượng thời gian.
9. Bộ phân loại, bộ chuẩn hoá, bộ khớp fact **dùng chung** cho oracle và bộ chấm (Q1). Mọi quyết định đọc thân trang tới
   BODY_CAP = 256 KB (DOC_CAP 4 MB cho JS/OpenAPI/sitemap); chỉ phần lưu log được cắt ngắn.
10. Tốc độ: worker ≤ 41 request trong mọi cửa sổ trượt 1 s (dấu thời gian kernel); Nuclei ≤ 81 (ngoại lệ khai báo).
    Run có restart/OOM → không hợp lệ (M4). Hạch toán mọi run.
11. Ghi file JSON/CSV quan trọng kiểu atomic; mỗi run có `run_manifest.json` (commit, hash cấu hình, hash neo AuditLog,
    machine_id); chuỗi băm log → CSV → bảng.

## Máy và tái lập
- Máy tham chiếu Windows dùng kho image **containerd**; ID ghim của image tự build (minio, petclinic, caddy-ratelimit) là
  digest OCI index → VM phải bật containerd snapshotter. Image tự build không tái lập bit-cho-bit: phân phối bản gốc
  (`scripts/export_canon_images.py` → `%USERPROFILE%\canon`; VM: `bootstrap_vm.sh --load-images ~/canon`).
- `RECON_DATA_DIR` mặc định `~/recon-data` (Linux) / `D:\` (Windows). `RECON_MACHINE_ID` = `may-nha` | `azure` | `oracle`.
- Chia việc theo biến thể (topology, seed); mọi chính sách của một seed trên cùng máy. Máy nào chưa qua hiệu chuẩn
  t01 s1 (`calibrate.py` + `compare_runs.py --calib`) thì không nhận job.

## Trạng thái và việc kế tiếp
Xem `notes/handoff/05-VIEC-TIEP-THEO.md`. Tóm tắt: commit mới nhất đã biết `d970cb2` (FP còn lại đã xử lý); bootstrap VM dừng vì hash
`nuclei_allowlist.json`/`wordlists.json` lệch (nghi CRLF); việc đang chờ: Prompt 3 (đảo việc thêm GT từ FP, alias trung tính, hiệu chuẩn dạng có / cuối, ngày seed cố định) gộp
(2) mã băm không phụ thuộc xuống dòng. Sau đó: hiệu chuẩn 3 máy → đo trần vòng 1 chia máy.

## Cách báo lại
Ngắn, theo thứ tự người dùng sẽ làm; luôn có: đã làm gì, test nào (số đạt), hash commit, lệnh người dùng cần chạy, điểm
nào cần người dùng quyết. Không tuyên bố "đạt" khi chưa có số đo.
