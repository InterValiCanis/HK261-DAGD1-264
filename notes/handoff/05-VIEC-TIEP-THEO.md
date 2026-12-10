> **CẬP NHẬT 11/12 00:35:** Prompt 3 trong file này là BẢN NHÁP CŨ, đã được thay bằng bản cuối do SV gửi trực tiếp (phương án A′: GT từ liệt kê có đặc quyền, không chép mục từ FP; bổ sung: chỉ nhóm (a) entry PHP là ứng viên GT, (b)/(c) và file tĩnh trung tính). Làm theo prompt SV đã gửi, KHÔNG theo bản nháp dưới đây.

# VIỆC TIẾP THEO (đúng thứ tự) — tính tới 10/12/2026 23:50

## Bước 0 — Trạng thái prompt
- Prompt 1 (2 nhóm FP còn lại): **ĐÃ XONG, commit `d970cb2`** — nhưng bước (ii) "thêm GT từ FP" được **đề xuất đảo lại** ở Prompt 3 (bản nháp).
- Prompt 2 (mã băm CRLF): chưa có báo cáo → hỏi VS Code; nếu chưa làm, Prompt 3 đã gộp vào.
- **Prompt 3 (bản nháp, CHƯA gửi):** trả lời 2 câu VS Code hỏi + đề xuất đảo bước (ii). Session mới đọc báo cáo
  `docs/bao-cao-vscode/2026-12-10-d970cb2-FP-con-lai.txt`, xác nhận với SV, chỉnh nếu cần rồi mới gửi.

### Prompt 1 — (ĐÃ LÀM, giữ để tra cứu)
Vân tay theo tiền tố; phân xử FP thành (i) file tĩnh, (ii) thiếu sót GT, (iii) lỗi phân loại. Kết quả: d970cb2.

### Prompt 2 — mã băm không phụ thuộc xuống dòng
```
BOOTSTRAP TRÊN VM: image đã đúng (containerd, loaded/skipped build). Dừng ở bước 5:
"sinh lại khác bản trong git (hash lệch): exports/p4/nuclei_allowlist.json, exports/p4/wordlists.json".
Kèm theo là git diff / git status / file(1) trên VM.

1. Xác định nguyên nhân bằng bằng chứng (nghi: CRLF do core.autocrlf trên Windows khi checkout SecLists/nuclei-templates;
   hoặc đường dẫn kiểu Windows / thứ tự liệt kê file trong JSON). Nêu rõ.
2. Sửa ở gốc, KHÔNG để VM ghi đè file trong git:
   - checkout SecLists và nuclei-templates với -c core.autocrlf=false trên MỌI máy (kể cả Windows), đúng commit ghim;
   - mã băm wordlist/template tính trên nội dung chuẩn hoá (LF) và đường dẫn tương đối kiểu POSIX, sắp xếp ổn định;
   - kiểm: worker đọc wordlist bỏ \r cuối dòng (nếu trước đây trên Windows có \r lọt vào request thì báo ngay — ảnh hưởng vòng 0).
3. Sinh lại 2 manifest trên Windows bằng quy tắc mới, commit; test: cùng thư mục với CRLF và LF cho cùng mã băm.
4. pytest -q xanh; kiểm thành phần đạt.
5. Gộp vào CÙNG commit với prompt "TRƯỚC HIỆU CHUẨN: xử lý 2 nhóm FP còn lại" nếu đang làm dở; nếu đã commit thì commit riêng.
commit: "fix(range-v2): line-ending-independent wordlist and template hashes; autocrlf-off checkouts"
BÁO LẠI: nguyên nhân + bằng chứng; có \r lọt vào request ở vòng 0 không; hash commit.
```
Bằng chứng nên gửi kèm (chạy trên Azure):
```bash
cd ~/recon
git status --short | head -20
git diff --stat
git diff exports/p4/wordlists.json | head -40
git config --get core.autocrlf; file $(find ~/recon-data -path '*SecLists*' -name '*.txt' | head -3)
```

### Prompt 3 — quyết định cho báo cáo d970cb2 (BẢN NHÁP — xác nhận với SV trước khi gửi)
```
QUYẾT ĐỊNH CHO d970cb2 (trước hiệu chuẩn, chỉ code + offline, KHÔNG chạy lab).

A. ĐẢO BƯỚC (ii): KHÔNG thêm mục từ FP vào GT.
 - Lý do: GT phải độc lập với công cụ được chấm. 1464 mục lấy từ chính phát hiện của thư viện vòng 0 có recall 100% theo
   cấu tạo → thổi phồng trần (t02-s2 0.843→0.913) và GT sẽ trôi mỗi khi thư viện đổi.
 - Làm: mục có thật, oracle xác minh được từ vị trí attacker nhưng không có trong manifest → tầng TRUNG TÍNH
   "verified_unlisted" ở bộ chấm (không TP, không FP, không vào |GT_k|). Giữ fp_adjudication.yaml làm bằng chứng nhưng
   đổi tên/vai trò thành danh sách trung tính; oracle KHÔNG đọc nó để sinh GT. Quy tắc áp như nhau cho mọi chính sách,
   mọi biến thể, và áp động: phát hiện mới ở vòng sau cũng qua cùng bước xác minh (không cần danh sách tĩnh).
 - Giữ nguyên: 100 mục → U1 (indistinguishable_under_prefix), 4 mục soft-404, file tĩnh trung tính.
 - Test: phát hiện đường dẫn thật ngoài manifest → trung tính; đường dẫn không tồn tại → FP; |GT| không đổi.

B. NHÓM (iv) ORIGIN BÍ DANH → trung tính "alias_origin" CÓ ĐIỀU KIỆN.
 - Chỉ trung tính khi oracle chứng minh từ log/định tuyến backend (không chỉ so nội dung) rằng request được phục vụ bởi
   cùng backend của một origin đã khai (vhost mặc định, IP literal). Không cộng TP cho origin chuẩn (tránh đếm đôi).
 - Báo riêng số alias_origin mỗi run (cột mới trong bảng chẩn đoán) — đây là lãng phí ngân sách, đã bị phạt qua chi phí.
 - Không chứng minh được → vẫn là FP.

C. SỬA BỘ PHÂN LOẠI (đồng ý đề xuất, mở rộng 1 điểm):
 - Hiệu chuẩn riêng dạng có "/" cuối (3 probe ngẫu nhiên có "/" cuối) khi dạng không "/" chỉ nhận 3xx.
 - Đầu dò anh em theo CHUỖI: với segment đầu S có ≥ k phản hồi cùng kiểu, thêm 3 probe "/S<ngẫu nhiên>" (không có "/"
   ngăn cách) để bắt catch-all kiểu Grafana /api*, Juice /api/users*. 200 thân rỗng giống probe ngẫu nhiên → không phân biệt.
 - Khai báo hằng số và chi phí cố định NGAY trong code + changelog (số probe, k, giới hạn tiền tố, phần cộng vào c_max);
   sau commit này không đổi nữa. Mẫu bị chặn (429/CRS) vẫn không lập vân tay.
 - Bộ phân loại dùng chung oracle/bộ chấm như cũ. Test fixture cho từng trường hợp.

D. NGÀY SEED CỐ ĐỊNH: bài/trang seed WordPress (và app nào có route theo ngày) dùng post_date cố định khai báo trong
   seed, không theo ngày chạy. Test: dựng 2 lần với đồng hồ khác nhau → cùng tập route. Nếu không làm được, oracle chuẩn
   hoá route ngày như 15 mục đã chuẩn hoá trước.

E. MÃ BĂM KHÔNG PHỤ THUỘC XUỐNG DÒNG: nếu prompt "mã băm wordlist/template" chưa làm thì làm luôn ở đây (checkout
   SecLists/nuclei-templates với core.autocrlf=false; băm trên nội dung LF + đường dẫn POSIX sắp xếp ổn định; worker bỏ \r
   cuối dòng; báo có \r lọt vào request vòng 0 không). Sinh lại 2 manifest trên Windows, commit.

F. Tính lại offline vòng 0 (như cách d970cb2): bảng 8 biến thể gồm FP, precision, U₁, macro recall trên GT GỐC (không
   có mục thêm), số verified_unlisted, alias_origin, (iii) còn lại. Kiểm thành phần + pytest -q xanh. Sửa HEAD tách nhánh:
   làm việc trên range-v2.

commit (một dòng, không ghi công AI):
"fix(range-v2): GT independent of tool output, neutral verified-unlisted and alias origins, slash and string-sibling soft-404 calibration, fixed seed dates"
BÁO LẠI: bảng trước/sau; (iii) còn bao nhiêu và nguyên nhân; trạng thái mục E; hash commit cuối (3 máy sẽ checkout).
```

## Bước 1 — Đưa 3 máy về cùng commit cuối
Trên mỗi VM (trong tmux `lab`):
```bash
cd ~/recon && git checkout -- . && git fetch && git checkout <HASH-CUỐI>
RECON_MACHINE_ID=azure bash scripts/bootstrap_vm.sh --load-images ~/canon     # Oracle: RECON_MACHINE_ID=oracle
```
Bảng phải toàn PASS; image tự build ghi "loaded / skipped build". Nếu `canon-manifest.json` đổi thì export lại trên máy nhà
(`python scripts/export_canon_images.py`) và chép lên:
```powershell
ssh -i C:\Users\Admin\.ssh\recon-azure-key.pem azureuser@20.222.88.5 "rm -rf ~/canon"
ssh -i C:\Users\Admin\.ssh\oracle.key ubuntu@129.221.185.58 "rm -rf ~/canon"
scp -r -i C:\Users\Admin\.ssh\recon-azure-key.pem $HOME\canon azureuser@20.222.88.5:~/canon
scp -r -i C:\Users\Admin\.ssh\oracle.key $HOME\canon ubuntu@129.221.185.58:~/canon
```

## Bước 2 — Hiệu chuẩn 3 máy (~40 phút, song song)
```bash
# mỗi VM
. .venv/bin/activate
RECON_MACHINE_ID=azure python scripts/calibrate.py --push      # Oracle: oracle
# máy nhà (Git Bash hoặc nhờ VS Code)
RECON_MACHINE_ID=may-nha python scripts/calibrate.py --push
# so sánh (máy nhà)
git fetch origin "refs/heads/results/*:refs/heads/results/*"
python scripts/compare_runs.py --calib results/may-nha-calib results/azure-calib results/oracle-calib
```
Đạt khi: GT ổn định trên từng máy, GT giống nhau giữa máy (sau ánh xạ IP theo khe), tập fact và chi phí thực bằng nhau,
tốc độ worker ≤ 41, gói rớt = 0. Chạy lại cùng máy: thêm `--replace`.

## Bước 3 — Đo trần vòng 1 chia máy (~4 giờ)
Máy nhà: t01 s1–2, t03 s1–2 · Azure: t04 s1–2 (chạy lại t04 s1 để có rate_verified) · Oracle: t02 s1–2.
Dùng `scripts/shard_jobs.py` + `scripts/run_queue.py` trong tmux; xong `export_results.py` trên mỗi máy và
`merge_results.py` trên máy nhà. Báo: bảng 8 biến thể vòng 0 → vòng 1, nhãn trượt mới, EV5.

## Bước 4 → A2…A6 theo bảng §9 của 01-BOI-CANH-TOAN-BO.md
Trước mỗi việc chạy lâu: báo SV ước lượng thời gian. Sau vòng 1: quyết định có vòng 2 không (chỉ khi < 0,85 và có cách
hợp lệ theo nhãn trượt), khoá thư viện (băm), rồi P5, P6, đăng ký trước, pilot, điền báo cáo.
