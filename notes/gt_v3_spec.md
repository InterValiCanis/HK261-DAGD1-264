# Đặc tả GT v3 — ground-truth từ bảng định tuyến lúc chạy và log máy chủ (BẢN NHÁP ĐĂNG KÝ TRƯỚC)

Ngày: 11/12/2026. Quyết định: SV, trong chat 11/12 16:10 ("Đổi ngay làm GT chính") và 16:14 (bản đầy đủ).
Trạng thái: NHÁP — phải được commit (một dòng) TRƯỚC khi tính bất kỳ recall nào bằng GT v3. Mọi thay đổi sau commit
ghi vào mục "Nhật ký sửa đặc tả" kèm ngày, lý do, và ghi rõ đã/chưa xem recall v3 lúc sửa.

## 0. Mục tiêu và nguyên tắc
- Bỏ bộ phân loại phản hồi (Q1) khỏi việc DỰNG GT. GT chỉ dựa trên dữ liệu có đặc quyền: cấu hình triển khai, image
  ghim digest, bảng định tuyến đọc từ bên trong ứng dụng đang chạy, spec/route list đóng gói trong image, cấu hình proxy
  và log phía máy chủ.
- Bộ phân loại vẫn là một phần của CÔNG CỤ được chấm (attacker tự quyết fact nào tồn tại); bộ chấm chỉ chuẩn hoá URL và
  so khớp với GT v3. Lỗi phân loại của công cụ vì vậy hiện ra thành fact sai hoặc trượt, không bị GT "hấp thụ".
- GT v3 không dùng bất kỳ đầu ra nào của thư viện action (kiểm bằng test, như A′).
- Báo cáo song song GT A′ và GT v3 cho vòng 0, 1, 2. GT chính từ ngày commit đặc tả này: v3. Không chọn lại GT theo kết quả.

## 1. Loại fact theo cấu tạo (không đổi so với A′)
domain_dns, ip, service, technology: lấy từ manifest triển khai và catalog (đúng theo cấu tạo). Kiểm "dựng đúng cấu
hình" bằng smoke test. Không đổi quy tắc hiện hành.

## 2. Endpoint
### 2.1 Tập ứng viên C (theo thứ tự ưu tiên nguồn, ghi nguồn cho từng mục)
- (R) Bảng định tuyến lúc chạy, đọc từ bên trong container:
  - Express (Juice Shop, Ghost): duyệt router stack của ứng dụng đang chạy (method GET, pattern, có middleware xác thực hay không).
  - WordPress: option `rewrite_rules` + danh sách route REST (`rest_get_server()->get_routes()`) qua wp-cli/PHP trong container.
- (S) Spec/route list đóng gói trong image đúng digest, cho ứng dụng không đọc được lúc chạy: Grafana (spec OpenAPI trong
  image), Prometheus (danh sách route API ở mã nguồn đúng tag), MinIO, Traefik, phpMyAdmin/Adminer (cây file + điểm vào PHP
  nhóm a như `privileged_fs`).
- (F) `privileged_fs` (giữ như A′).
Ứng dụng không có nguồn R hoặc S nào: giữ manifest A′ cho ứng dụng đó, ghi nguồn `manifest_a2`, báo cáo số mục loại này.

### 2.2 Route dạng mẫu
Mỗi mẫu (`/api/Products/{id}`) sinh đúng MỘT thể hiện: tham số lấy giá trị nhỏ nhất tồn tại trong dữ liệu mồi đọc từ
cơ sở dữ liệu/fixture trong container. Không xác định được giá trị → mẫu thành mục TRUNG TÍNH (không vào GT chính).
Bộ chấm: một fact của công cụ khớp mẫu nếu URL khớp pattern của mẫu (bất kỳ giá trị tham số nào).

### 2.3 Quan sát được từ vị trí attacker (thay bộ phân loại)
Với mỗi ứng viên, oracle gửi một GET không xác thực từ vị trí attacker (header như thư viện), rồi quyết định CHỈ bằng
dữ liệu phía máy chủ:
- proxy log: request có được chuyển tới upstream đúng ứng dụng không (status upstream);
- WAF log: có bị CRS chặn không;
- app log / bảng định tuyến: đường dẫn khớp route nào (route cụ thể, hay route bắt-tất-cả / SPA fallback / 404 handler).
Phân tầng:
- Khớp route cụ thể, không bị chặn, không bị middleware xác thực từ chối → GT chính.
- Middleware xác thực từ chối (401/403 hoặc redirect đăng nhập do route xác thực) → U1 `auth_only` (trung tính).
- WAF chặn → `waf_protected` (trung tính).
- Chỉ khớp route bắt-tất-cả / fallback / 404 → KHÔNG phải endpoint.
- Không xác định được bằng dữ liệu máy chủ → trung tính, ghi lý do; báo cáo tỉ lệ mục loại này (nếu > 10% ở một app thì
  báo SV trước khi dùng).
Bí danh origin: dùng bảng định tuyến có đặc quyền `gt["routing"]` như A′.

## 3. Exposure
Dùng đúng danh mục luật exposure đã khoá (`exposure_rules`), nhưng đánh giá trên dữ liệu có đặc quyền:
- version_disclosure: từ cấu hình (vd `server_tokens on`, header mặc định của framework ở phiên bản ghim) và file trong docroot (README/ChangeLog/package.json…) có trong image VÀ là endpoint GT chính theo §2.3.
- admin_login: route GT chính được tài liệu/mã của app đánh dấu là đăng nhập quản trị.
- api_docs: file spec/trang tài liệu API là endpoint GT chính.
- backup_config, directory_listing: file trong cây image khớp mẫu luật và là endpoint GT chính; listing từ cấu hình
  autoindex/serve-index.
Luật nào cần nội dung phản hồi mà không suy được từ dữ liệu đặc quyền → ghi "chưa áp dụng được", báo SV, không tự suy.

## 4. Kiểm và bàn giao
- Tính GT v3 hai lần trên mỗi biến thể dev seed 1–2 (ổn định), trên 3 máy (giống nhau).
- Test: GT v3 không đọc đầu ra thư viện; route dạng mẫu; phân tầng §2.3 trên fixture.
- Bảng so sánh A′ vs v3 theo biến thể × loại: số mục, mục chỉ ở A′, mục chỉ ở v3 (kèm lý do) — SAU khi commit đặc tả.
- Tính lại recall vòng 0 và vòng 1 theo v3 (offline từ log), báo cả A′ và v3; nhãn trượt theo v3 cho thiết kế vòng 2.

## Nhật ký sửa đặc tả
- 11/12/2026 (SV duyệt trong chat ~17:03, "Duyệt tất cả"; CHƯA xem recall v3 — chưa dựng GT v3 nào). Lý do: khi cài
  đặt 21b, §2.1–§2.3 chưa đủ để quyết các điểm sau (RESULT 21b G1–G5):
  - G1 (§2.2): tham số -> dữ liệu mồi theo BẢNG ÁNH XẠ VIẾT TAY theo từng app (`range/catalog/gt/v3_params.yaml`);
    mỗi dòng ghi nguồn trong mã app (model/bảng, file:dòng ở tag ghim); bảng được commit TRƯỚC khi dựng GT. Mẫu không có
    trong bảng -> TRUNG TÍNH.
  - G2 (§2.2): "giá trị nhỏ nhất" = giá trị ở hàng có KHOÁ CHÍNH nhỏ nhất.
  - G3 (§2.2): tham số tuỳ chọn -> bỏ (dùng dạng gốc không có tham số). Tham số liệt kê `(a|b|…)`: oracle probe phần tử
    ĐẦU; bộ chấm cho khớp BẤT KỲ phần tử.
  - G4 (§2.1 S): được tải mã nguồn Prometheus/MinIO/Traefik đúng tag ghim ở mức máy chủ (không từ lab); ghi hash/commit
    của nguồn dùng.
  - G5 (§2.3): status upstream (`$upstream_status`, `$upstream_addr`) trong log nginx CHỈ bật ở chế độ build gt3 (dựng
    GT). Build gt3 chỉ khác build thường ở log + bộ đọc; hash manifest build thường không đổi (có test).

- 11/12/2026 (SV duyệt trong chat ~20:40, "Duyệt cả 4"; CHƯA xem recall v3 — 21c mới chạy dựng GT, chưa chấm).
  Lý do: thử driver 21c cho thấy (i) MinIO mở thẳng không có log phía máy chủ → 100% "không xác định" (> 10%);
  (ii) spec OpenAPI trong image Grafana không có route giao diện (vd /login).
  - (§2.3, MinIO) Ở chế độ build gt3 bật log audit/trace của CHÍNH MinIO (mỗi lệnh API + status) làm log phía máy chủ;
    build thường không đổi (test). Không bật được → mục MinIO = trung tính, ghi lý do.
  - (§2.1 S, Grafana) Thêm route giao diện từ mã nguồn Grafana đúng tag ghim (nơi đăng ký route), ghi hash nguồn như G4.

- 11/12/2026 (SV duyệt trong chat ~21:08, "Duyệt tất cả"; CHƯA xem recall v3 — 21c chỉ dựng GT, chưa chấm).
  Lý do: thử t01-s1 bản 7469006 (RESULT 21c giữa chừng): route UI Grafana trả 302 → /login nhưng log router Grafana
  không có Location; §3 chưa nói nguồn "được đánh dấu"; metrics_unauth và luật header chưa suy được.
  - A (§2.3, Grafana): auth_only suy từ MIDDLEWARE XÁC THỰC gắn với route trong `pkg/api/api.go` đúng tag ghim
    (vd reqSignedIn, reqGrafanaAdmin, reqOrgAdmin, authorize…; như đọc middleware Express). Location oracle thấy (3xx →
    /login) CHỈ để kiểm chéo: báo tỉ lệ khớp hai cách, liệt kê mục lệch.
  - B (§3): "được tài liệu/mã của app đánh dấu" = route_tag của manifest catalog A′ CHỈ khi tag có nguồn tài liệu (src);
    tag không nguồn → không dùng; luật tương ứng "chưa áp dụng được" cho route đó.
  - C (§3, metrics_unauth): route metrics (route_tag có nguồn) là GT chính (không xác thực) → exposure; không cần thân.
  - D (§3, version_disclosure theo header): BẢNG MẶC ĐỊNH theo server/framework ở phiên bản ghim (nginx server_tokens,
    Express X-Powered-By, PHP expose_php, Caddy/Traefik/…); mỗi dòng có nguồn tài liệu chính thức + cấu hình thực của
    range; bảng commit TRƯỚC khi dùng.
  - E (§2.3, MinIO console): không có log máy chủ → mục = TRUNG TÍNH, ghi lý do (theo quyết định 21c mục 2).

- 11/12/2026 ~22:20 (SV duyệt "Duyệt cả 4"; ĐÃ xem recall v3 ở 21d). Grafana có `anonymous_viewer = true` (vd t03-s2):
  GIỮ quy tắc A — route UI quan sát được (log app, không bị middleware chặn với người ẩn danh) là GT chính; không có quy
  tắc riêng. Không đổi luật/GT nào khác ở lượt này (231 mục A′ ngoài R/S/F chỉ phân loại: exports/gt_v3/a2_only_231.md).

- 15/12/2026 ~10:20 (TASK 37a mục 1, SV giao 09:38 và 10:00 "dựng GT t05, t06 bằng ĐÚNG bộ dựng GT v3"; held-out CHƯA chạy chính sách
  hay hành động trinh sát nào, CHƯA có recall held-out; dữ liệu pilot dev đã xem). Không đổi quy tắc §2–§3; chỉ khai nguồn cho 3 app
  chưa có ở dev, trong `range/catalog/gt/heldout/` (GT và hash của biến thể dev không đổi, có test). Commit TRƯỚC khi dựng.
  - (§2.1 S) PetClinic: `@GetMapping` trong mã nguồn đúng commit ghim + endpoint actuator theo tài liệu Spring Boot (không bật → 404 →
    không phải endpoint). Petstore3: spec OpenAPI lấy từ image ghim (sha256 kiểm) + trang HTML trong `server.war` (F). Gitea: route ở
    `routers/install/routes.go` đúng tag v1.27.3, vì cấu hình range hiện có chạy Gitea với `INSTALL_LOCK = false` (trang cài đặt,
    router chính không được nạp); bộ dựng kiểm `app.ini` trong container, khác `false` → dừng.
  - (G1/G2) Dữ liệu mồi của PetClinic/Petstore nằm trong bộ nhớ → giá trị khoá chính nhỏ nhất đọc từ fixture trong image, ghi `const`.
  - (§2.3) Petstore mở thẳng: access log Jetty trong container. Gitea ở trang cài đặt KHÔNG ghi log request (kể cả bật
    `LOGGER_ROUTER_MODE`) → khi mở thẳng (t05) mục Gitea = trung tính "không có log máy chủ", như MinIO console; qua proxy (t06) theo
    log proxy. Tỉ lệ > 10% → báo SV trước khi dùng.
  - Oracle của bộ dựng (một GET mỗi ứng viên, §2.3) là một phần của bộ dựng GT, không phải hành động của thư viện; không in đường dẫn.

- 16/12/2026 ~13:30 (TASK 43, SV duyệt 12:58; BỔ SUNG SAU PILOT). Lý do: ở GT held-out dựng 15/12, tỉ lệ trung tính quá cao (Gitea t05 100 %,
  MinIO t05 38,9 %, Prometheus t06 100 %). ĐÃ xem tỉ lệ trung tính held-out và toàn bộ dữ liệu pilot dev; CHƯA có lượt trinh sát held-out nào,
  CHƯA có recall held-out. Commit TRƯỚC khi dựng. Chỉ áp cho held-out; GT dev đã khoá không đổi. **Chốt trước:** nếu sau lần dựng này tỉ lệ
  vẫn > 10 % ở biến thể nào thì vẫn dùng và báo đúng số, không sửa thêm vòng nào.
  - (Cấu hình) Gitea chạy với `INSTALL_LOCK = true` và dữ liệu mẫu cố định của `range/gen/v2/gitea_seed.sh` (2 người dùng, 2 kho công khai,
    1 kho riêng, 4 issue; tên theo fixture kiểm thử của chính Gitea, không chọn theo wordlist hay hành vi công cụ). Cổng, host, TLS, route
    proxy, số container không đổi. Dữ liệu tạo xong trước khi cổng của ứng dụng mở. Hash manifest t05, t06 đổi (mục `seed_data`).
  - (§2.1 S, Gitea) Danh sách route đọc từ mã nguồn đúng v1.27.3: `routers/web`, `routers/api/v1`, `routers/api/packages`,
    `routers/private`, git HTTP, LFS (bộ đọc `range/gen/v2/gt/go_routes.py`). Không lấy `/api/actions*` (giao thức runner) và một route
    `MatchPattern` (api.go:589). Đăng ký trùng mẫu: lấy bản sau. `{x:chữ}` → chính chữ đó; `{x:a|b}` → liệt kê (G3).
  - (§2.2, Gitea) `*` ở CUỐI một route có tiền tố cụ thể là tham số phần đuôi đường dẫn, không phải route bắt-tất-cả; mẫu ghi `**`.
    Tham số lấy từ dữ liệu mẫu (G1/G2); đối tượng không có trong dữ liệu mẫu (tổ chức, nhãn, PR, tag, gói, webhook…) → trung tính.
  - (§2.3 và luật A, Gitea) Trạng thái lấy từ access log của chính Gitea (mở thẳng, chỉ bật ở build gt3) hoặc log proxy. `auth_only`
    suy từ middleware xác thực trong mã nguồn (`reqSignIn`, `adminReq`, `reqToken`, `reqSelfOrAdmin`, `reqBasicOrRevProxyAuth`, `reqSiteAdmin`).
  - (§2.3, Prometheus mở thẳng) Bằng chứng là bộ đếm có sẵn `prometheus_http_requests_total{handler, code}`, đọc trước và sau mỗi
    request oracle. Nhãn `handler` trùng mẫu route → khớp route đó, trạng thái là `code`. CHI TIẾT THEO HANDLER, KHÔNG THEO ĐƯỜNG DẪN.
    Handler khác tăng → fallback, không phải endpoint. Không handler nào tăng → không xác định.
  - (§2.3, MinIO console mở thẳng, không TLS) Dùng bản ghi HTTP của Zeek (đường dẫn, trạng thái). Đây là **bằng chứng mạng, không phải
    nhật ký máy chủ**: không cho biết route nào khớp, chỉ cho biết trạng thái trả về của route có trong danh sách S. Có TLS → giữ trung tính.
  - Giới hạn khai báo: mẫu `/{username}` và `/{username}/{reponame}` của Gitea rộng, bộ chấm khớp chúng với MỌI đường dẫn một hoặc hai đoạn
    trên origin Gitea (§2.2, cùng cách với `/{slug}` của Ghost). Không đổi bộ chấm.
