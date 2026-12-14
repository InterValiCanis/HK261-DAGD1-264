# Đối chiếu quy trình 2 LVTN → thư viện action (TASK 30g, D01/T02)

**Phạm vi tuyên bố.** Đây là ánh xạ *chức năng* từ các bước quy trình mô tả trong hai luận văn tiền nhiệm (Phạm Thành Công 2021; Nguyễn Minh Linh 2024) sang action tương đương trong thư viện của đề tài, dùng làm baseline `workflow_reproduced` (#4, notes/baselines_spec.md, khoá 11/12). **Không** tuyên bố đã tái lập đúng hệ thống, phiên bản công cụ hay kết quả của luận văn: nguồn chỉ là việc đọc tài liệu (bìa, tóm tắt, mục lục, chương đánh giá/kết luận), không chạy mã gốc, không có log gốc; trạng thái tái lập của cả hai: UNVERIFIED.

Nguồn: research-docs/FINAL_PHASE1_COMPLETION.zip!audit/LEGACY_BASELINE_AUDIT.md (sha256 LF `a1fc6aa145721b777f47add07ca1591aec093ab550725ddfd5fd58accbb6f2e7`); notes/baselines_spec.md #4; thư viện tại commit round2-prep `8c5fa251fdbc3548512932733d13bc0e8c313139` (policies.WORKFLOW_ORDER, library.SPEC); wordlist SecLists @ `d768eca266c5332ba677e03db1a7f4b41e4e1eb4`.

## Bảng ánh xạ

| # | bước quy trình gốc (công cụ gốc) | action trong thư viện (số, nhóm) | phiên bản/cấu hình dùng trong lab | sai lệch có chủ đích |
|---|---|---|---|---|
| 1 | Thu thập thụ động (subfinder / amass passive) | `ct_log_query` (#1, passive); `passive_dns` (#2, passive) | nguồn thụ động giả lập trong lab | Nguồn thụ động là dịch vụ CT/passive-DNS GIẢ LẬP trong lab (không Internet); không wayback/gau. |
| 2 | Brute DNS chủ động (amass active / brute DNS) | `dns_brute_large` (#4, dns) | dns_large 2000 dòng | Wordlist SecLists subdomains-top1million-5000 ghim commit, cắt 2000 dòng đầu (dns_large); tốc độ ≤ R = 40 req/s. |
| 3 | Dò virtual host qua Host header (ffuf, Minh Linh) | `vhost_enum` (#22, http) | vhost 100 dòng | Thực hiện bằng attack_worker (Python) thay ffuf; wordlist vhost ghim; cùng trần tốc độ. |
| 4 | Quét cổng top-1000 (naabu / nmap) | `ports_top1000` (#9, ports) | ports_top1000 1000 cổng | attack_worker quét TCP connect (1 lần, không retry) danh sách nmap-ports-top1000 (SecLists ghim) thay quét SYN của naabu/nmap; không nhận diện OS/phiên bản dịch vụ kiểu nmap -O/-sV. |
| 5 | Thăm dò HTTP (httpx) | `http_probe` (#10, http) | attack_worker (image python 3.12.16 ghim) | attack_worker; đọc thân tới BODY_CAP 256 KB (quy tắc 9). |
| 6 | Nhận diện công nghệ (Aquatone / Wappalyzergo) | `tech_fingerprint` (#11, http) | attack_worker (image python 3.12.16 ghim) | Nhận diện từ header/thân theo chữ ký của thư viện; không chụp màn hình (Aquatone). |
| 7 | Crawl (hakrawler / gospider) | `crawl_deep` (#14, crawl) | độ sâu 3, ≤ 100 trang | Crawler của attack_worker, độ sâu 3, ≤ 100 trang; không nguồn lịch sử bên ngoài. |
| 8 | Dò nội dung (ffuf / dirsearch) | `cd_generic` (#17, cd) | cd_generic 4748 dòng | attack_worker với Web-Content/common.txt (SecLists ghim) thay wordlist mặc định của ffuf/dirsearch. |
| 9 | Quét Nuclei | `nuclei_tech` (#23, nuclei); `nuclei_exposure_info` (#24, nuclei) | Nuclei v3.11.1 / templates v10.5.4, allowlist info | Nuclei v3.11.1, templates v10.5.4 ghim; CHỈ allowlist mức info (tag tech|exposure, hash ghim), luôn -ni; bản gốc chạy toàn bộ template — sai lệch lớn nhất, bắt buộc theo ROE (quy tắc 2). |

Thứ tự thực thi (policies.WORKFLOW_ORDER): `ct_log_query` → `passive_dns` → `dns_brute_large` → `vhost_enum` → `ports_top1000` → `http_probe` → `tech_fingerprint` → `crawl_deep` → `cd_generic` → `nuclei_tech` → `nuclei_exposure_info`.

Sai lệch chung cho mọi bước:

- Mọi action đi qua Gateway (scope ROE, ngân sách cứng, kill switch), ghi audit chuỗi băm.
- Trần tốc độ R = 40 request trong mọi cửa sổ 1 s (đo bằng dấu thời gian kernel); AIMD theo origin khi gặp 429.
- Lab cô lập (Docker --internal, không default route, DNS không forward): bỏ mọi bước cần Internet.
- Thứ tự cố định theo pipeline gốc, không phản ứng quan sát (chính sách tiền tố): chạy 1 lần ở B_max rồi cắt theo lưới B.

## Bằng chứng đánh giá trong luận văn gốc (theo hồ sơ đọc, không xác minh lại)

- Công (2021): Ch. 6, PDF 62–66 — kiểm thử đơn vị/tích hợp, so đầu ra công cụ; Bảng 6.2 sáu mục Pass. Không thấy GT độc lập, PRF chuẩn hoá, CI trong các đoạn đã đọc.
- Linh (2024): Ch. 5, PDF 115–126 — kiểm thử đơn vị/tích hợp, đối chiếu đầu ra và thời gian; Bảng 5.14 đối sánh tính năng. Chưa xác lập matched conditions, PRF, CI.
- Hệ quả: số liệu gốc không so trực tiếp với recall theo GT của đề tài; workflow_reproduced chỉ là đại diện chức năng của quy trình dưới cùng Gateway, ngân sách và GT.

## Kết quả workflow_reproduced trong pilot P7 (GT v3, từ 30a)

| biến thể | B=1000 | B=2500 | B=5000 | B=10000 |
|---|---|---|---|---|
| t01-s1 | 0,0238 | 0,0238 | 0,2718 | 0,5572 |
| t01-s2 | 0,1190 | 0,1190 | 0,3333 | 0,6495 |
| t02-s1 | 0,1111 | 0,1111 | 0,2833 | 0,6437 |
| t02-s2 | 0,1111 | 0,1111 | 0,3667 | 0,8447 |
| t03-s1 | 0,0714 | 0,0714 | 0,3611 | 0,6711 |
| t03-s2 | 0,1190 | 0,1190 | 0,3667 | 0,6687 |
| t04-s1 | 0,1190 | 0,1190 | 0,7532 | 0,7532 |
| t04-s2 | 0,1190 | 0,1190 | 0,7457 | 0,7457 |
