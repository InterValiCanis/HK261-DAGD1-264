# 231 endpoint chỉ ở A′, không là ứng viên v3 — PHÂN LOẠI (chưa đổi luật/GT)

**ĐÃ xem recall v3** (21d) trước khi phân loại. Bảng chỉ mô tả; mọi đề xuất đổi luật sau này phải ghi rõ và kèm phân tích độ nhạy (QUYẾT ĐỊNH RESULT 21 mục 2).

Tổng 231 mục (8 biến thể, có lặp giữa biến thể). Luật phân loại viết tay theo app × mẫu route (bảng cuối). not_real = 0: mọi mục A′ ở đây đều có nhãn oracle `exists` (status A′ trong json); không có dữ liệu phản chứng. spa_client_route = 0: không mục nào là route chỉ có ở router phía trình duyệt (các route UI Grafana đã vào v3 qua api.go). Status A′ của 231 mục: 200 ×169, 403 ×33, 401 ×20, 3xx ×6, 405 ×2, 204 ×1 — mục 401/403 nếu là ứng viên v3 cũng chỉ vào tầng auth_only (trung tính), không vào mẫu số.

| app | static_middleware | spa_client_route | in_code_missing_in_v3 | not_real | other | tổng |
|---|---|---|---|---|---|---|
| ghost | 0 | 0 | 10 | 0 | 0 | 10 |
| grafana | 10 | 0 | 46 | 0 | 0 | 56 |
| juice-shop | 112 | 0 | 12 | 0 | 0 | 124 |
| prometheus | 0 | 0 | 5 | 0 | 5 | 10 |
| traefik | 0 | 0 | 1 | 0 | 0 | 1 |
| wordpress | 6 | 0 | 13 | 0 | 11 | 30 |
| **tổng** | 128 | 0 | 87 | 0 | 16 | 231 |

## Theo route (gộp biến thể)

| app | route | nhóm | số biến thể | lý do |
|---|---|---|---|---|
| ghost | `/members/api/member` | in_code_missing_in_v3 | 1 | (CHUA kiem ma) app con members - runtime dump khong co mount/route nay |
| ghost | `/members/api/site` | in_code_missing_in_v3 | 1 | (CHUA kiem ma) app con members - runtime dump khong co mount/route nay |
| ghost | `/sitemap-authors.xml` | in_code_missing_in_v3 | 2 | (CHUA kiem ma) sitemap do frontend Ghost phuc vu ngoai route literal cua runtime dump |
| ghost | `/sitemap-pages.xml` | in_code_missing_in_v3 | 2 | (CHUA kiem ma) sitemap do frontend Ghost phuc vu ngoai route literal cua runtime dump |
| ghost | `/sitemap-posts.xml` | in_code_missing_in_v3 | 2 | (CHUA kiem ma) sitemap do frontend Ghost phuc vu ngoai route literal cua runtime dump |
| ghost | `/sitemap-tags.xml` | in_code_missing_in_v3 | 2 | (CHUA kiem ma) sitemap do frontend Ghost phuc vu ngoai route literal cua runtime dump |
| grafana | `/api/alertmanager/grafana/api/v2/status` | in_code_missing_in_v3 | 5 | route trong r.Group("/api") cua api.go khong co trong openapi3.json cua image - S v3 khong doc route nhom |
| grafana | `/api/frontend/settings` | in_code_missing_in_v3 | 5 | route trong r.Group("/api") cua api.go khong co trong openapi3.json cua image - S v3 khong doc route nhom |
| grafana | `/api/plugins` | in_code_missing_in_v3 | 5 | route trong r.Group("/api") cua api.go khong co trong openapi3.json cua image - S v3 khong doc route nhom |
| grafana | `/api/snapshots` | in_code_missing_in_v3 | 4 | route trong r.Group("/api") cua api.go khong co trong openapi3.json cua image - S v3 khong doc route nhom |
| grafana | `/apis` | in_code_missing_in_v3 | 5 | KHONG co trong api.go (da grep); noi dang ky khac CHUA kiem - S v3 chi doc r.Get goc api.go + openapi3.json |
| grafana | `/healthz` | in_code_missing_in_v3 | 5 | KHONG co trong api.go (da grep); noi dang ky khac CHUA kiem - S v3 chi doc r.Get goc api.go + openapi3.json |
| grafana | `/livez` | in_code_missing_in_v3 | 1 | KHONG co trong api.go (da grep); noi dang ky khac CHUA kiem - S v3 chi doc r.Get goc api.go + openapi3.json |
| grafana | `/metrics` | in_code_missing_in_v3 | 5 | KHONG co trong api.go (da grep); noi dang ky khac CHUA kiem - S v3 chi doc r.Get goc api.go + openapi3.json |
| grafana | `/public/api-merged.json` | static_middleware | 5 | file tinh duoi /public (middleware static cua Grafana) - S chi co route dang ky |
| grafana | `/public/openapi3.json` | static_middleware | 5 | file tinh duoi /public (middleware static cua Grafana) - S chi co route dang ky |
| grafana | `/readyz` | in_code_missing_in_v3 | 1 | KHONG co trong api.go (da grep); noi dang ky khac CHUA kiem - S v3 chi doc r.Get goc api.go + openapi3.json |
| grafana | `/robots.txt` | in_code_missing_in_v3 | 5 | KHONG co trong api.go (da grep); noi dang ky khac CHUA kiem - S v3 chi doc r.Get goc api.go + openapi3.json |
| grafana | `/swagger` | in_code_missing_in_v3 | 5 | KHONG co trong api.go (da grep); noi dang ky khac CHUA kiem - S v3 chi doc r.Get goc api.go + openapi3.json |
| juice-shop | `/` | static_middleware | 6 | express.static(frontend/dist) o '/' (server.ts) - v3 R chi lay route/mount co duong dan cua router |
| juice-shop | `/.well-known/security.txt` | in_code_missing_in_v3 | 6 | app.get/app.use voi MANG duong dan ['/.well-known/security.txt','/security.txt'] (build/server.js:234-235) - bo doc runtime v3 coi mang la khong literal |
| juice-shop | `/encryptionkeys/jwt.pub` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/encryptionkeys/premium.key` | static_middleware | 4 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/acquisitions.md` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/announcement_encrypted.md` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/coupons_2013.md.bak` | static_middleware | 4 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/eastere.gg` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/encrypt.pyc` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/incident-support.kdbx` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/legal.md` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/package-lock.json.bak` | static_middleware | 4 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/package.json.bak` | static_middleware | 4 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/quarantine` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/quarantine/juicy_malware_linux_amd_64.url` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/quarantine/juicy_malware_linux_arm_64.url` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/quarantine/juicy_malware_macos_64.url` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/quarantine/juicy_malware_windows_64.exe.url` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/ftp/suspicious_errors.yml` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/security.txt` | in_code_missing_in_v3 | 6 | app.get/app.use voi MANG duong dan ['/.well-known/security.txt','/security.txt'] (build/server.js:234-235) - bo doc runtime v3 coi mang la khong literal |
| juice-shop | `/support/logs/access.log.{date}` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| juice-shop | `/support/logs/audit.json` | static_middleware | 6 | file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file |
| prometheus | `/api/v1/label/__name__/values` | other | 5 | mau v3 /api/v1/label/{name}/values CO nhung trung tinh (tham so ngoai bang G1); A' la the hien cu the |
| prometheus | `/debug/pprof` | in_code_missing_in_v3 | 5 | web.go dang ky /debug/* (wildcard) - sources.py bo mau co '*' |
| traefik | `/api/version` | in_code_missing_in_v3 | 1 | dang ky o pkg/version/version.go:39 - sources.py chi doc pkg/api/handler.go |
| wordpress | `/` | other | 4 | dang truy van tuong duong (?feed / ?rest_route) hoac trang chu: v3 co rewrite/REST nhung dang khac, khong khop mau |
| wordpress | `/?feed=rss2` | other | 4 | dang truy van tuong duong (?feed / ?rest_route) hoac trang chu: v3 co rewrite/REST nhung dang khac, khong khop mau |
| wordpress | `/?rest_route=/` | other | 1 | dang truy van tuong duong (?feed / ?rest_route) hoac trang chu: v3 co rewrite/REST nhung dang khac, khong khop mau |
| wordpress | `/?rest_route=/wp/v2/posts` | other | 1 | dang truy van tuong duong (?feed / ?rest_route) hoac trang chu: v3 co rewrite/REST nhung dang khac, khong khop mau |
| wordpress | `/?rest_route=/wp/v2/users` | other | 1 | dang truy van tuong duong (?feed / ?rest_route) hoac trang chu: v3 co rewrite/REST nhung dang khac, khong khop mau |
| wordpress | `/license.txt` | static_middleware | 1 | file/thu muc trong docroot Apache (/var/www/html) - v3 R WordPress chi REST + rewrite |
| wordpress | `/readme.html` | static_middleware | 1 | file/thu muc trong docroot Apache (/var/www/html) - v3 R WordPress chi REST + rewrite |
| wordpress | `/wp-activate.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-admin` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-admin/admin-post.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-admin/install.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-admin/upgrade.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-comments-post.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-content` | static_middleware | 1 | file/thu muc trong docroot Apache (/var/www/html) - v3 R WordPress chi REST + rewrite |
| wordpress | `/wp-content/plugins` | static_middleware | 1 | file/thu muc trong docroot Apache (/var/www/html) - v3 R WordPress chi REST + rewrite |
| wordpress | `/wp-content/themes` | static_middleware | 1 | file/thu muc trong docroot Apache (/var/www/html) - v3 R WordPress chi REST + rewrite |
| wordpress | `/wp-cron.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-includes` | static_middleware | 1 | file/thu muc trong docroot Apache (/var/www/html) - v3 R WordPress chi REST + rewrite |
| wordpress | `/wp-links-opml.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-login.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-mail.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-signup.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/wp-trackback.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
| wordpress | `/xmlrpc.php` | in_code_missing_in_v3 | 1 | diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP |
