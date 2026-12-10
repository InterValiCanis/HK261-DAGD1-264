# BỐI CẢNH TOÀN BỘ — ĐACN GĐ1 (bàn giao session, 10/12/2026 22:30)

> Tài liệu này là nguồn sự thật duy nhất cho session mới. Đọc hết trước khi làm gì.
> Ngôn ngữ làm việc: **tiếng Việt**. Mọi phần báo cáo viết bằng **LaTeX**, cùng định dạng các file hiện có.

---

## 1. Đề tài và người làm

- **Tên:** Nghiên cứu và xây dựng hệ thống trinh sát Web thích nghi theo ngân sách và dấu vết quan sát phục vụ kiểm thử bảo mật được ủy quyền.
- **SV:** Nguyễn Đắc Nghĩa — MSSV 2312265. **CBHD:** TS. Nguyễn An Khương (Khoa KH&KT Máy tính, ĐH Bách khoa — ĐHQG-HCM).
- **Kế hoạch:** GĐ1 = ĐACN HK261 (**hạn nộp báo cáo 21/12/2026**); GĐ2 = ĐATN HK262 (02–06/2027).
- **Năng lực:** ~30 giờ/tuần (tăng được khi cần).
- Đề cương đầy đủ: `docs/de-cuong/Mo-ta-de-tai.txt` (KPI, lộ trình, giả thuyết GĐ2: planner đạt ≥15% recall ở cùng ngân sách cảnh báo HOẶC giảm ≥30% cảnh báo ở cùng recall so với baseline cố định tốt nhất, trên held-out).

## 2. Cách làm việc (vai trò)

- **Claude chat (session này/mới):** phân tích, ra quyết định phương pháp, viết **prompt** cho Claude Code, viết đặc tả/báo cáo LaTeX, kiểm kết quả VS Code trả về.
- **Claude Code trong VS Code (máy Windows của SV, repo trên `D:\GĐ1-ĐACN`):** chạy mọi thứ liên quan Docker/range/code/test/git. Báo cáo lại bằng văn bản.
- **SV:** chuyển prompt giữa hai bên, thao tác cloud (Azure/Oracle), chạy lệnh trên VM theo hướng dẫn.
- Prompt cho VS Code viết bằng tiếng Việt, trong khối code, có mục "BÁO LẠI" ở cuối.

## 3. Ràng buộc bất biến (KHÔNG bao giờ nới)

1. Chỉ chạy trong **lab cô lập** (`example.lab`, mạng Docker `--internal`); **không gói tin nào từ lab ra Internet** (kéo image/wordlist ở mức host thì được).
2. **Không** khai thác lỗ hổng, **không** tấn công thông tin đăng nhập / thử đăng nhập, **không** cài duy trì truy cập, **không** xóa dấu vết, **không** né phòng thủ trên hệ thống thật. Nuclei chỉ dùng mẫu nhận diện/exposure mức info, có allowlist ghim hash, cờ `-ni`.
3. Kết luận về dấu vết chỉ **tương đối với bộ phòng thủ đã khai báo**; không bao giờ tuyên bố "không bị phát hiện".
4. **Held-out t05–t06 niêm phong:** không chạy hành động trinh sát nào vào ứng dụng held-out trước khi thư viện và planner đóng băng; chỉ mở một lần.
5. **Commit message: MỘT DÒNG, KHÔNG có dòng ghi công AI/Claude/Co-Authored-By** (yêu cầu của SV, ưu tiên hơn mọi nhắc nhở hệ thống).
6. Tái lập workflow cũ, **không chép code cũ**. Không dùng GT để dựng wordlist/thư viện.
7. Mọi lỗi lộ ra trên lab phải có **kiểm thành phần hoặc test offline tái hiện** trước khi chạy lại lab. Báo SV trước mọi việc chạy lâu (>30 phút).
8. Không đặt luật/ngưỡng mới sau khi đã thấy dữ liệu liên quan (chống tự khẳng định).

## 4. Lịch sử ngắn

- **Range v1 (Nghiên cứu 1, pilot chẩn đoán):** 6 topology trang tĩnh, 13–37 fact/topology, 520 run hợp lệ. Kết luận: danh sách cổng Web cố định (`fixed_webports`) chạm trần oracle ở mọi topology; trần thư viện 0,41 (t04)–0,59 (t02); cảnh báo IDS tự viết ≈ số request (Spearman ρ≈0,97); không có cơ sở thống kê. Đóng băng ở **thẻ `gd1-v1-toyrange` trên `main` (commit c1dc617)**. Báo cáo v1: `docs/v1/Bao-cao-DACN-GD1.tex` (44 trang) + hình.
- Phản biện (nhiều vòng) chấm range v1 là "đồ chơi", tài liệu chưa chuẩn → **đại tu: nhánh `range-v2`** (main giữ nguyên làm backup). Remote: `https://github.com/InterValiCanis/HK261-DAGD1-264.git`.
- SV giới hạn **tối đa 6 topology** (theo đề cương), muốn phức tạp hơn chứ không nhiều hơn → 4 dev + 2 held-out, biến thể theo hạt giống.

## 5. Thiết kế Range v2 (chi tiết trong `docs/Dac-ta-range-v2.tex`)

- **Ứng dụng thật (ghim digest):** Juice Shop (Node), Ghost 6 + MySQL 8 (production), WordPress + MariaDB, phpMyAdmin, Adminer, Grafana, MinIO, Prometheus (dev); Gitea, Spring PetClinic, Swagger Petstore (held-out; họ Java chỉ ở held-out); proxy Traefik/Nginx/Caddy(rate limit).
- **Topology:** t01 Traefik+Juice(sau CRS)+MinIO+Grafana+tĩnh; t02 Nginx+WordPress(sau CRS)+Ghost+phpMyAdmin cổng thay thế, wildcard DNS; t03 Caddy(rate limit)+Grafana+MinIO+Juice :3000+Prometheus :9090; t04 một IP 5 vhost (WordPress, Grafana, Juice, Prometheus, Adminer); t05/t06 held-out.
- **Biến thể theo vị trí:** sau proxy hay cổng riêng; "khe" vai trò (phpMyAdmin|Adminer; Grafana|Prometheus); TLS host không cố định. EV7: ≥4 app, ≥5 host/vhost, ≥2 cổng không chuẩn, ≥1 host TLS cố định.
- **GT nhiều tầng:** hạ tầng (manifest), công nghệ (catalog), endpoint (manifest route từ tài liệu/mã nguồn đúng phiên bản), exposure (quy tắc khai báo, không cấy), oracle xác minh từ vị trí attacker; `gt_audit.jsonl`.
- **Quyết định phân xử Q1–Q6:** Q1 bộ phân loại dùng chung oracle/bộ chấm; Q2 tầng `waf_protected` ngoài mẫu số; Q3 GT nới (400/422/500/501 khác soft-404); Q4 chỉ số macro theo loại fact; Q5 production mode; Q6 mẫu số độ phủ route = GT chính.
- **Taxonomy mục trượt (khóa commit 26fb6fc trước khi xem mục trượt):** U1 chỉ có sau đăng nhập/không phân biệt được; U2 bị WAF chặn; U3 tham số không có giá trị công khai (U = loại khỏi mẫu số); M1 không có trong wordlist công khai; M2 vượt giới hạn crawl; M3 tiền điều kiện không thỏa; M4 mục tiêu sập (lỗi đo → chạy lại).
- **Thư viện 24 action** (P4): ct_log_query, passive_dns, dns_brute_small/large, tls_san, ports_web/web_alt/admin/top1000, http_probe, tech_fingerprint, robots_sitemap, crawl_shallow/deep, js_link_extract, openapi_probe, cd_generic/api/admin/backup_config/tech_specific, vhost_enum, nuclei_tech, nuclei_exposure_info. Wordlist từ SecLists ghim commit. DAG tiền điều kiện. c_max tất định.
- **Hình thức hóa:** U_α = (1/|K_eff|) Σ_k (TP_k − α·FP_k)/|GT_k|, α=1 chính, α=2 độ nhạy; K_eff = loại có GT≠∅; fact thuộc tầng bị loại / relaxed_exists (chế độ strict) / file tĩnh là **trung tính**. Ngân sách cứng: khởi động a khi C_{t−1}+c_max(a) ≤ B. Đơn vị chi phí: 1 HTTP request = 1 truy vấn DNS = 1 probe cổng.
- **ROE tốc độ:** R = 40 request trong mọi cửa sổ trượt 1 s (worker, đo trên dây bằng dấu thời gian kernel, dung sai +1). **Ngoại lệ khai báo: Nuclei** tự giới hạn cửa sổ cố định → đỉnh tới 2R=80 (chú thích ở mọi bảng dấu vết; xin GVHD duyệt bằng văn bản). Mọi chính sách chạy đúng R trong so sánh chính; điều nhịp chậm là ablation GĐ2 (thời gian phiên có ngân sách, baseline cùng mức nhịp).
- **Phòng thủ:** Suricata ET Open (ghim hash), Zeek phát hiện quét theo ngưỡng, ModSecurity CRS v4 đếm theo IP. EV6 (khóa): cùng tập request ở 40 và 5 req/s, 10 lần mỗi tốc độ; góc nhìn đạt nếu Mann–Whitney p<0,05 sau Holm trên 3 góc nhìn VÀ Â12≥0,71; EV6 đạt khi ≥2/3. D_react dời sang GĐ2.
- **EV1–EV8**: xem Phụ lục A báo cáo v2. **EV4: trần macro ≥ 0,85** (quy ước thiết kế, neo Terwee 2007 — KHÔNG phải chuẩn); tối đa 2 vòng mở rộng thư viện, chỉ kỹ thuật chung; không hạ ngưỡng; nếu không đạt → báo sai lệch + recall chuẩn hóa theo trần. **EV5:** C_lib ≥ 5·B_max.
- **12 baseline (khóa):** cố định/tiền tố (4): passive_only, fixed_all, best_fixed_dev, workflow_reproduced; chạy riêng từng B (8): best_fixed_dev_fill, oracle_fixed, random_fill, greedy_static, eps_greedy, ucb, linucb_cost_only, dp_privileged. Lưới B = {1 000; 2 500; 5 000; 10 000}.
- **Thống kê (sửa sau audit RT-05):** đơn vị = biến thể; **10 hạt giống × 1 lần lặp / topology dev** (40 biến thể); họ ≤7 giả thuyết chính mỗi topology (Holm); kiểm hoán vị phân tầng gộp; script kiểm lực p_min·m<0,05 trước P7. Chiến dịch xác nhận: 40×(4+8×4)=**1 440 run** (~100 giờ 1 máy). GĐ1 chỉ chạy **pilot 288 run** (seed 1–2, mô tả).

## 6. Kết quả đã có

- **P1 an toàn:** canary 0 request qua 4 adapter, đối chứng dương = 1 (commit 7eaf321). Canary chạy lại được (`scripts/canary_check.py`, commit fefc875).
- **P3 GT:** 121–235 fact/biến thể (t01 160–168; t02 121; t03 193–194; t04 219–235); exposure 16–24 (v1: 0–1).
- **P4 vòng 0 (commit 6b259ff):** trần macro t01 0,672/0,758; t02 0,619/0,843; t03 0,791/0,734; t04 0,838 (rate_verified=false, lưu trữ ở `exports/p4/archive/t04-s1_R40_pre-kernel-ts/`)/0,823. 607 mục trượt: M2 304, M1 141, M3 104, U2 30, chưa phân loại 28 (đã phân loại sau), M4 0. EV5 đạt (C_lib min 52 984).
- **Đo tải Juice Shop:** 25–45 req/s heap phẳng; 55–65 sát ngưỡng; ~100 sập (exit 139) → R=40. t04 s1 sau R: 0 restart (trước 19 OOM).
- **Lỗi đo đã bắt & sửa:** httpx fallback scheme; WAF 403 coi là exists; Content-Length khai sai (proxy cắt đuôi) → test tiền tố có điều kiện theo quan sát; quy kết cảnh báo IDS sai vai trò; script kiểm chéo bỏ query; sniffer dấu thời gian ứng dụng → kernel; thân trang đọc 4 KB → BODY_CAP 256 KB chung (DOC_CAP 4 MB cho JS/OpenAPI); oracle gọi hàm không tồn tại; GT dao động do trang liệt kê bị cắt → lấy lại từ backend (audit listing_source); log Juice theo ngày → chuẩn hóa `{date}`; làm nóng trước oracle; GT nới đối xứng (relaxed_exists); capability: bỏ NET_RAW trừ attacker, bỏ SYS_NICE Suricata.
- **FP endpoint (vân tay soft-404 theo hành vi, commit e0fa3d3):** t04-s1 20 472→3 062; t02-s2 18 326→1 160; còn 2 nhóm chưa xử lý (xem §8).
- **Audit Gemini** (3 file trong `docs/audit/`): chấp nhận RT-05 (thống kê), RT-07 (chia 0), RT-01 (-ni, allowlist hash), RT-03 (tốc độ hiệu dụng), RT-08 (không thêm wordlist sau khi thấy mục trượt; phán mù), RT-09, RT-11, RT-12; **bác** sàn EV4<0,70 (đặt sau khi thấy dữ liệu) và giới hạn Nuclei ở proxy (không làm được với HTTPS).

## 7. Hạ tầng máy

| Máy | Cấu hình | Vai trò | Ghi chú |
|---|---|---|---|
| Máy nhà (Windows, Docker Desktop, kho **containerd**) | Docker ~8,3 GB | máy tham chiếu; t01 + t03 | repo `D:\GĐ1-ĐACN`; RAM trống có lúc 422 MB → không chạy song song |
| Azure for Students | 4 vCPU/16 GB (dòng D, vùng được phép theo policy) | t04 | IP 20.222.88.5, user `azureuser`; quota sinh viên 4 vCPU, không xin tăng được; nhớ **Stop (deallocated)** |
| Oracle Cloud (trial 300 USD/30 ngày, hết ~09/01/2027) | x86 E5/E4.Flex 2 OCPU (4 vCPU)/16 GB, `uname -m`=x86_64 | t02 | IP 129.221.185.58, user `ubuntu`; xuất kết quả trước khi hết trial |
| Google Cloud | trial 300 USD/90 ngày (đang chờ trả trước 800 000 đ, hoàn lại được) | dự phòng GĐ2 | giới hạn 8 lõi; chưa dùng |

- VM đã: cài Docker, bật **containerd snapshotter**, deploy key riêng (`github-recon`), clone repo về `~/recon`, nạp image gốc `~/canon` (minio, petclinic, caddy-ratelimit: loaded/skipped build ĐÚNG mã băm ghim).
- **Image tự build không tái lập bit-cho-bit** → phân phối bản gốc từ máy nhà (`scripts/export_canon_images.py` → `%USERPROFILE%\canon`). Lâu dài: đẩy GHCR theo digest.
- Chia việc theo **biến thể (topology, seed)**; mọi chính sách của một seed trên cùng máy; mỗi máy qua **hiệu chuẩn t01 s1** (`scripts/calibrate.py`, `compare_runs.py --calib`). Lưu ý: trên Oracle phải dùng `RECON_MACHINE_ID=oracle` (SV từng gõ nhầm `azure`).

## 8. TRẠNG THÁI HIỆN TẠI (điểm dừng)

Commit mới nhất đã biết: **e0da72b** (canonical image export, load-before-build, kiểm kho image). Bootstrap trên 2 VM **dừng ở bước 5**: `sinh lại khác bản trong git (hash lệch): exports/p4/nuclei_allowlist.json, exports/p4/wordlists.json` — nghi do **CRLF** (core.autocrlf trên Windows) hoặc đường dẫn kiểu Windows trong manifest.

**Cập nhật 10/12 23:47 — VS Code đã làm prompt "2 nhóm FP còn lại": commit `d970cb2`** (pytest 574/1, chưa chạy lab;
số "sau" là ước tính offline bằng container thật ở khe 3). Kết quả chính: FP endpoint giảm mạnh (vd. t02-s2 18326 → 413);
100 mục GT → U1 (indistinguishable_under_prefix); **1464 mục GT được THÊM từ FP (source=fp_adjudication, 496 route, WordPress 408)**;
còn nhóm (iii) lỗi phân loại (dạng có `/` cuối chưa hiệu chuẩn; catch-all theo chuỗi như Grafana `/api*`) và nhóm (iv)
"origin bí danh" (vhost mặc định / IP literal). Prompt mã băm CRLF: **chưa thấy báo cáo**.

**Hai câu VS Code đang chờ quyết** (nguyên văn báo cáo: `docs/bao-cao-vscode/2026-12-10-d970cb2-FP-con-lai.txt`):
(a) nhóm (iv) origin bí danh chấm trung tính hay FP; (b) có hiệu chuẩn riêng dạng có `/` cuối trước khi khoá thư viện không.

**Đề xuất của session cũ (CHƯA gửi VS Code — session mới xem xét, xác nhận với SV rồi mới gửi):**
1. **KHÔNG thêm mục từ FP vào GT** (đảo bước (ii)): mục có thật nhưng thiếu manifest → tầng trung tính `verified_unlisted`
   (không TP, không FP, không vào mẫu số recall). Lý do: GT phải độc lập với công cụ được chấm; mục lấy từ chính phát hiện
   của thư viện vòng 0 có recall 100% theo cấu tạo → thổi phồng trần (vd. t02-s2 0.843 → 0.913) và GT sẽ trôi theo mỗi
   vòng thư viện. Ghi rõ trong báo cáo như một quyết định phân xử P4.
2. **Origin bí danh (iv) → trung tính `alias_origin`** nếu oracle xác nhận từ log backend rằng cùng backend của origin đã
   khai phục vụ; báo riêng số lượng; chi phí đã phạt qua ngân sách.
3. **Sửa bộ phân loại** trước khi khoá: hiệu chuẩn thêm dạng có `/` cuối và đầu dò anh em theo chuỗi (`/api<ngẫu nhiên>`);
   chi phí khai báo cố định ngay bây giờ.
4. **Ngày bài seed WordPress cố định** (không theo ngày chạy) để GT giống nhau giữa máy/ngày.

Bản nháp prompt: **Prompt 3** trong `05-VIEC-TIEP-THEO.md` (gộp cả việc mã băm CRLF nếu chưa làm).
Sau đó: 3 máy checkout commit cuối → bootstrap → **hiệu chuẩn 3 máy (~40 phút)** → **đo trần vòng 1 chia máy (~4 giờ)**.

## 9. Lộ trình còn lại GĐ1 (khớp Mục 9 báo cáo v2)

| ID | Việc | Hạn |
|---|---|---|
| A1 | Sửa code theo rà soát; vòng mở rộng thư viện 1 (sửa DAG M3, crawl_deep_large ≤500 trang, dirlist_expand ≤200/thư mục, trích đường dẫn JSON/JS; **không thêm wordlist**, bỏ Spring khỏi danh sách theo công nghệ); đo trần vòng 1 | 10–12/12 |
| A2 | P5 phòng thủ có trạng thái + EV6 | 12–14/12 |
| A3 | P6 held-out + topology đối chứng âm (1 host, 1 app, cổng chuẩn, không TLS/CT/vhost), smoke test, niêm phong (không in recall) | 14–16/12 |
| A4 | Văn bản đăng ký trước + script kiểm lực | 16–17/12 |
| A5 | Pilot 288 run (chia 3 máy ~7–8 giờ) | 16–18/12 |
| A6 | Điền số, xóa mọi ô "[chờ: …]", GVHD đọc bản 19/12, **nộp 21/12** | 18–21/12 |

Quy tắc cắt giảm: nếu 15/12 chưa có EV6 → pilot chỉ t01, t03 (144 run). Vòng 2 mở rộng thư viện chỉ khi vòng 1 < 0,85 và có cách hợp lệ.

Việc **sau** GĐ1 (GĐ2): lập GT seed 3–10 (kiểm bộ sinh tạo được 10 vector vị trí khác nhau/topology trước), đo trần 40 biến thể, chiến dịch 1 440 run, planner (primal–dual BwK + lookahead DAG; LinUCB là mở rộng), W1–W6 theo bảng SMART trong báo cáo.

## 10. Tài liệu đầu ra hiện có

- `docs/Dac-ta-range-v2.tex/.pdf` (14 trang, đặc tả trình GVHD) + `docs/tai-lieu-v2.tex` (danh mục tài liệu đã kiểm chứng; key terwee2007, smartgantt…).
- `docs/Bao-cao-tien-do-range-v2.tex/.pdf` (4 trang, đã nộp/trình thầy 11/12).
- `docs/baocao-v2/` — **báo cáo ĐACN v2 bản tiệm cận final** (39 trang): file chính `Bao-cao-DACN-GD1-v2.tex` + `ch0…ch9`, `phuluc.tex`, hình v1. Các ô chờ số liệu dùng macro `\pend{}` và `\pendbox{}` (màu cam) — phải xóa hết trước khi nộp. Kế hoạch GĐ2 theo SMART (bảng mục tiêu W1–W6, bảng giờ/tuần tổng 426 giờ, Gantt khớp từng dòng, mốc Go/No-Go G1 28/02, M5 28/03, G2 18/04, M6 16/05, M7 06/06; Tết Đinh Mùi 06/02/2027).
- Biên dịch thử: XeLaTeX (thay inputenc/fontenc/babel bằng fontspec + polyglossia); bản nộp dùng pdfLaTeX trên Overleaf (T5, babel vietnamese, lmodern). Tránh ký tự Unicode ngoài chữ Việt trong .tex.

## 11. Ghi chú trình bày cho hội đồng

- U_α với run thư viện đầy đủ âm sâu (do FP) — đừng trình bày U cho run thư viện; chỉ dùng cho chính sách ở ngân sách B, kèm precision và bảng từng loại.
- Nghiên cứu 1 giữ nguyên số liệu, vai trò chẩn đoán; không trộn số v1/v2.
- GVHD đã cảnh báo kế hoạch kiểu "mỗi tuần vá một hạn chế": mọi kế hoạch phải SMART, có tiêu chí đo được, giờ công, phụ thuộc, Go/No-Go, Gantt khớp bảng.
