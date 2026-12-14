# Luật khai trước khi đếm — TASK 34b (trạng thái bằng chứng) và 34d (khớp một-một endpoint)

Nhãn: **bổ sung sau pilot** (SV duyệt 14/12 09:11). Luật này được commit TRƯỚC khi chạy bất kỳ phép đếm nào. Bộ chấm chính
(`score.recall`, recall macro GT v3) KHÔNG đổi.

## 34d — Precision endpoint theo khớp một-một

Bối cảnh: precision/F1 theo loại trong 30a chỉ tính khi khớp song ánh. Có 83 run fill bị NA vì khớp nhiều-một.

Luật (áp cho mọi loại; chỉ đổi kết quả ở loại có khớp nhiều-một):
1. Chuẩn hoá URL đúng như bộ chấm: dùng chính `score.match` và quy tắc trung tính của `score.recall`. Không chuẩn hoá thêm.
2. TP = số mục GT được ít nhất một fact dự đoán khớp (= `found` của bộ chấm).
3. Các fact dự đoán khớp cùng một mục GT được gộp thành 1 TP. Phần dư là **trùng**, không phải FP:
   trùng = max(0, số fact khớp − TP).
4. FP = số fact dự đoán không khớp mục GT nào và không trung tính (= `fp` của bộ chấm).
5. Precision₁₋₁ = TP / (TP + FP); Recall = TP / |GT_k|; F1₁₋₁ = 2PR/(P+R). Một fact khớp nhiều mục GT thì mọi mục đó đều tính
   là TP (như recall).
6. Báo song song với cách cũ: cột song ánh giữ nguyên, NA khi nhiều-một. Áp cho pilot P7 và các run TASK 32/33.

## 34b — Trạng thái bằng chứng (observed / inferred / conflicting / stale)

Dữ liệu có sẵn (pilot P7 + vòng 2):
- `attacker_facts.json`: lần quan sát ĐẦU của mỗi fact (step, action, attrs: origin/path/status/rule/evidence).
- Log theo lần gọi: tập (loại, giá trị) quan sát được ở mỗi lần gọi, không có thuộc tính.
- Access log proxy: từng request HTTP của attacker (host, path, status, thời điểm).

Log KHÔNG giữ giá trị thuộc tính theo từng lần quan sát (vd phiên bản công nghệ), nên trạng thái conflicting/stale chỉ xác định
được qua mã phản hồi HTTP trong access log proxy.

Luật (mỗi fact có đúng một trạng thái; ưu tiên stale > conflicting > inferred > observed):
- **inferred**: fact loại `technology` (suy từ header/thân/chữ ký) hoặc `service` (suy từ cổng/banner/giao thức).
- **observed**: các loại còn lại (`domain_dns`, `ip`, `endpoint`, `exposure`), thấy trực tiếp trong phản hồi DNS/HTTP/TCP. Gồm
  fact từ nguồn thụ động giả lập (CT/pDNS): thấy trực tiếp trong phản hồi của nguồn đó.
- Với fact `endpoint`/`exposure` có (origin, path), xét các request của attacker tới cùng (host, path) trong access log proxy.
  Khớp theo host + path, bỏ cổng vì một số định dạng log không ghi cổng. Bỏ qua 429 (giới hạn tốc độ, không phải trạng thái
  tài nguyên).
  - **stale**: có ít nhất một phản hồi 2xx/3xx trước, và phản hồi CUỐI CÙNG là 404 hoặc 410.
  - **conflicting**: không stale, nhưng có ≥ 2 lớp phản hồi khác nhau trong {2xx/3xx, 401/403, 404/410, 5xx}. Ví dụ 200 rồi 403
    do WAF.
  - Fact không có request nào khớp trong log proxy (truy cập trực tiếp không qua proxy, DNS, cổng…) giữ trạng thái theo loại.
- `conflicting` theo giá trị (≥ 2 phiên bản khác nhau cho cùng công nghệ): **NA**, vì log không giữ giá trị theo từng lần quan
  sát.

Báo:
- số fact theo trạng thái × loại × chính sách (pilot: theo chính sách × B; vòng 2: theo biến thể);
- precision theo trạng thái: TP/(TP+FP) trong các fact ở trạng thái đó, dùng phép khớp của bộ chấm chung; fact trung tính
  không tính.
