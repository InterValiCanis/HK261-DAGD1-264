# Chẩn đoán M3 vòng 0 (offline, 8 biến thể, 110 mục M3 = 104 gốc + 6 do luật mục 2)

Nguồn: `exports/p4/diag/diag_ceiling.json`, `lib_log.jsonl`, manifest, log proxy/Zeek. Không chạy lab.

## Nguyên nhân gốc

| nguyên nhân | số mục | tiền điều kiện không thoả | action lẽ ra mở đường | xử lý |
|---|---|---|---|---|
| R1_ten_khong_nguon_cong_khai | 49 | ten host khong co trong CT/pDNS/wordlist/link -> IP khong bao gio biet -> khong quet cong, khong probe | dns_brute/vhost_enum (ten khong co trong nguon) - KHONG phai loi DAG; mo rong (quet CIDR) ngoai pham vi | khong sua (thieu nguon, M1 phia ten) |
| R2_wildcard_mot_cong | 36 | ten co nguon chung thuc (pDNS) bi gan wildcard vi '/' o cong 80 giong ten ngau nhien; vhost that o cong khac | vhost_enum kiem lai tren tung cong mo -> origin (ten, cong) | SUA: attested_wildcard_names + vhost_enum ghi origin (test_dag_fixes 3,4) |
| R3_goc_redirect_cong_khac | 12 | '/' redirect sang cong khac cung host (MinIO API -> console) -> origin 'khong song' -> khong action nao chay | http_probe danh dau song -> cd/crawl/nuclei | SUA: root_live (test_dag_fixes 2) |
| R4_host_thieu_cong | 13 | header Host thieu cong khac mac dinh -> app tra Location tuyet doi mat cong -> redirect bi coi la sang origin khac -> origin 'khong song' / muc thanh 'redirect' | http_probe / cd voi Host dung (host:port) | SUA: labhttp.host_value (test_dag_fixes 1) |

## Theo biến thể

| biến thể | R1_ten_khong_nguon_cong_khai | R2_wildcard_mot_cong | R3_goc_redirect_cong_khac | R4_host_thieu_cong |
|---|---|---|---|---|
| t01-s1 | 13 | 0 | 0 | 0 |
| t01-s2 | 5 | 0 | 4 | 13 |
| t02-s1 | 31 | 18 | 0 | 0 |
| t02-s2 | 0 | 18 | 0 | 0 |
| t03-s1 | 0 | 0 | 4 | 0 |
| t03-s2 | 0 | 0 | 4 | 0 |
| t04-s1 | 0 | 0 | 0 | 0 |
| t04-s2 | 0 | 0 | 0 | 0 |

## t02-s1 (49) so với t02-s2 (18)

- Chung: `digest.example.lab` (app news/ghost) có trong pDNS nhưng DNS của t02 là wildcard; phép thử wildcard chỉ so `/` ở cổng 80 → tên bị loại; vhost thật ở :8080 (s1) / :8443 (s2) → 15 endpoint + 2–3 exposure + header mỗi biến thể (R2).
- Khác biệt vị trí: **dbadmin**. s1: phpMyAdmin chạy TRỰC TIẾP trên IP riêng 10.10.0.68 với tên `db-admin.example.lab` KHÔNG có trong pDNS/CT/wordlist → IP không bao giờ biết → 20 endpoint + 6 exposure + 1 IP + 1 dịch vụ + công nghệ phpmyadmin (R1 = 31 mục). s2: dbadmin là adminer tên `database.example.lab` CÓ trong pDNS → tìm thấy, không thành M3.

## Bằng chứng từng lỗi đã sửa

- R4: proxy log t04-s2: attacker `GET /doc` cổng 8081 → 301 (Location dựng từ Host thiếu `:8081` → sang origin cổng 80), `/doc/` chỉ do Nuclei gửi (không ghi quan sát). `labhttp.fetch` gửi `Host: tên` không kèm cổng (trái RFC 9110 §7.2). Traefik `--api.insecure` (:8080) redirect `/` theo Host tương tự → origin IP:8080 'không sống' (10 endpoint + 3 exposure). Cùng nguyên nhân với 4 endpoint 'chưa phân loại' của t04-s2 (`/doc`, `/libraries`, `/locale`, `/vendor`).
- R3: Zeek http.log: `/` của MinIO API (:9000, hoặc :80 sau caddy) trả 307 sang console → nhãn redirect → `live=False` → không action nào chạy trên API (4 endpoint `/minio/health/*` mỗi biến thể).
- R2: `passive_dns` (t02-s1 bước 1) / `ct_log_query` (t02-s2) tìm ra `digest`; `dns_brute` phân giải về IP wildcard và `wc_http == same` ở cổng 80 → `wildcard=True` → không vào `resolved()` → không `http_probe`.
- (DAG) tên do `vhost_enum` xác nhận chỉ thành fact `domain_dns`; `http_probe` (thứ tự 10) chạy trước `vhost_enum` (12) nên không bao giờ thành origin.

R1 không phải lỗi: thư viện không có nguồn nào cho tên đó (mở rộng — quét CIDR — nằm ngoài phạm vi sửa lỗi).
Ghi chú: R3 cho `storage.example.lab:80` (t03-s2) chỉ được sửa nếu Location trỏ cùng host khác cổng; nếu trỏ host khác thì vẫn M3 (đúng quy tắc bí danh).
