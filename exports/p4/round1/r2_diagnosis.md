# TASK 19 - Chan doan muc truot vong 1 cho vong 2 (offline; KHONG sua thu vien)

Nguon: D:/round1_src; bien the hop le: t01-s1, t01-s2, t02-s2, t03-s1, t03-s2, t04-s1, t04-s2 (t02-s1 khong hop le - loai). Nhan M1/M2/M3 theo luat da khoa (p4_diag + p4_label_rules); tru domain_dns.

Tai nguyen tham chieu trich tu image da ghim (khong qua lab): grafana_build, juice, prom, tr, tr_html, wp_admin.

## Nguyen nhan

| nguyen nhan | thu duoc bang ky thuat chung | so muc | mo ta |
|---|---|---|---|
| js_concat_base | co | 133 | JS ghep tien to + doan: `host + "/doan"` / apiPrefix + `/doan` - extractor phat doan rieng (404 o goc) |
| not_in_public_assets | khong | 109 | Khong co trong tai nguyen cong khai da trich - chi ma nguon/tai lieu may chu (oracle: manifest route) |
| js_param_route | co | 55 | Route tham so: goc (vd /api/Products) co trong JS, gia tri tham so do JS ghep luc chay (`${host}/${id}`) - can thu gia tri mau / lay id tu phan hoi danh sach |
| js_template_prefix | co | 34 | JS co route trong template `${host}/route` - regex _JS_PATH doi dau nhay ngay truoc '/' |
| server_rendered_unverified | khong | 32 | WordPress/Ghost: HTML do may chu sinh dong, khong tai lap offline duoc - CHUA xac minh tham chieu (khong tinh) |
| js_relative_noslash | co | 20 | JS co duong dan tuong doi khong '/' dau (vd "public/openapi3.json") - regex bo qua |
| m3_precondition | khong | 18 | M3: tien dieu kien khong dat (origin/cong chua duoc probe, action khong chay) |
| admin_only_page | khong | 18 | Chi tham chieu trong trang quan tri sau dang nhap (wp-admin) - ung vien U1, khong thu bang ky thuat chung |
| no_corpus | khong | 17 | App khong co tai nguyen tham chieu trich duoc offline (minio/phpmyadmin) - chua xac minh tham chieu |
| js_literal_not_fetched | co | 8 | Chuoi "/route" co trong JS cong khai nhung file JS do attacker khong tai (chunk lazy/import tuong doi) |

**Tong muc thu duoc bang ky thuat chung (khong wordlist moi): 250 / 444** (cong tren 7 bien the).

## (app, tien to) x nguyen nhan

| app | tien to | nguyen nhan | nhan | so muc | bien the |
|---|---|---|---|---|---|
| prometheus | /api/v1 | js_concat_base | {'M1': 80} | 80 | 5 |
| juice-shop | /support/logs | not_in_public_assets | {'M2': 20, 'M1': 4} | 24 | 6 |
| prometheus | /api/v1 | not_in_public_assets | {'M1': 15} | 15 | 5 |
| juice-shop | /encryptionkeys | not_in_public_assets | {'M2': 10, 'M1': 2} | 12 | 6 |
| juice-shop | /rest/admin | js_concat_base | {'M2': 10, 'M1': 2} | 12 | 6 |
| juice-shop | /rest/passkey | js_concat_base | {'M2': 10, 'M1': 2} | 12 | 6 |
| juice-shop | /rest/web3 | js_concat_base | {'M2': 10, 'M1': 2} | 12 | 6 |
| minio | /minio/health | no_corpus | {'M1': 12} | 12 | 3 |
| grafana | /public/api-merged.json | js_relative_noslash | {'M2': 10} | 10 | 5 |
| grafana | /public/openapi3.json | js_relative_noslash | {'M2': 10} | 10 | 5 |
| minio | /api/v1 | m3_precondition | {'M3': 6} | 6 | 2 |
| juice-shop | /.well-known/passkey-endpoints | not_in_public_assets | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /api/Addresss | js_param_route | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /api/Cards | js_param_route | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /api/Deliverys | js_param_route | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /api/PrivacyRequests | not_in_public_assets | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /api/Products | js_param_route | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /api/Recycles | js_param_route | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /encryptionkeys/jwt.pub | not_in_public_assets | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /rest/2fa | js_template_prefix | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /rest/admin | js_literal_not_fetched | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /rest/languages | js_template_prefix | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /rest/order-history | js_concat_base | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /rest/products | js_template_prefix | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /rest/products | js_param_route | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /rest/tags | js_template_prefix | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /rest/track-order | js_param_route | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /snippets/fixes | js_param_route | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /snippets | js_param_route | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /the/devs | not_in_public_assets | {'M2': 5, 'M1': 1} | 6 | 6 |
| juice-shop | /this/page | not_in_public_assets | {'M2': 5, 'M1': 1} | 6 | 6 |
| wordpress | /wp-admin/network | server_rendered_unverified | {'M2': 6} | 6 | 3 |
| wordpress | /wp-admin/user | server_rendered_unverified | {'M2': 6} | 6 | 3 |
| prometheus | /-/healthy | not_in_public_assets | {'M1': 5} | 5 | 5 |
| prometheus | /-/quit | not_in_public_assets | {'M1': 5} | 5 | 5 |
| prometheus | /-/ready | js_template_prefix | {'M1': 5} | 5 | 5 |
| prometheus | /-/reload | not_in_public_assets | {'M1': 5} | 5 | 5 |
| prometheus | /api/v1 | js_template_prefix | {'M1': 5} | 5 | 5 |
| prometheus | /federate | not_in_public_assets | {'M1': 5} | 5 | 5 |
| minio | /minio/health | m3_precondition | {'M3': 4} | 4 | 1 |
| minio | / | m3_precondition | {'M3': 4} | 4 | 2 |
| juice-shop | /encryptionkeys/premium.key | not_in_public_assets | {'M2': 4} | 4 | 4 |
| traefik | /api/http | js_concat_base | {'M1': 3} | 3 | 1 |
| wordpress | /wp-admin/authorize-application.php | server_rendered_unverified | {'M2': 3} | 3 | 3 |
| wordpress | /wp-admin/contribute.php | admin_only_page | {'M2': 3} | 3 | 3 |
| wordpress | /wp-admin/erase-personal-data.php | admin_only_page | {'M2': 3} | 3 | 3 |
| wordpress | /wp-admin/export-personal-data.php | admin_only_page | {'M2': 3} | 3 | 3 |
| wordpress | /wp-admin/privacy-policy-guide.php | admin_only_page | {'M2': 3} | 3 | 3 |
| wordpress | /wp-admin/privacy.php | admin_only_page | {'M2': 3} | 3 | 3 |
| wordpress | /wp-admin/site-editor.php | admin_only_page | {'M2': 3} | 3 | 3 |
| wordpress | /wp-admin/site-health.php | server_rendered_unverified | {'M2': 3} | 3 | 3 |
| wordpress | /wp-admin/term.php | server_rendered_unverified | {'M2': 3} | 3 | 3 |
| ghost | /ghost/api | server_rendered_unverified | {'M2': 3} | 3 | 1 |
| service | service | m3_precondition | {'M3': 2} | 2 | 1 |
| traefik | /api/rawdata | not_in_public_assets | {'M1': 2} | 2 | 1 |
| traefik | /api/version | js_concat_base | {'M1': 2} | 2 | 1 |
| wordpress | /?feed=rss2 | server_rendered_unverified | {'M2': 2} | 2 | 2 |
| ghost | /members/api | server_rendered_unverified | {'M2': 2} | 2 | 1 |
| minio | /api/v1 | no_corpus | {'M1': 2} | 2 | 1 |
| wordpress | /?rest_route= | server_rendered_unverified | {'M2': 2} | 2 | 1 |
| wordpress | /?rest_route=/wp | server_rendered_unverified | {'M2': 2} | 2 | 1 |
| ip | ip | m3_precondition | {'M3': 1} | 1 | 1 |
| technology | technology | m3_precondition | {'M3': 1} | 1 | 1 |
| traefik | /api/entrypoints | js_concat_base | {'M1': 1} | 1 | 1 |
| traefik | /api/overview | js_concat_base | {'M1': 1} | 1 | 1 |
| traefik | /api/tcp | js_concat_base | {'M1': 1} | 1 | 1 |
| traefik | /api/udp | js_concat_base | {'M1': 1} | 1 | 1 |
| juice-shop | /rest/basket | js_param_route | {'M2': 1} | 1 | 1 |
| grafana | /api/admin | js_literal_not_fetched | {'M2': 1} | 1 | 1 |
| grafana | /api/alertmanager | js_concat_base | {'M2': 1} | 1 | 1 |
| grafana | /api/datasources | js_literal_not_fetched | {'M2': 1} | 1 | 1 |
| grafana | /api/playlists | js_concat_base | {'M2': 1} | 1 | 1 |
| grafana | /livez | not_in_public_assets | {'M2': 1} | 1 | 1 |
| grafana | /readyz | not_in_public_assets | {'M2': 1} | 1 | 1 |
| phpmyadmin | /config.sample.inc.php | no_corpus | {'M1': 1} | 1 | 1 |
| phpmyadmin | /show_config_errors.php | no_corpus | {'M1': 1} | 1 | 1 |
| phpmyadmin | /yarn.lock | no_corpus | {'M1': 1} | 1 | 1 |

## Can tren macro moi bien the neu thu het cac muc 'co'

| bien the | macro vong 1 | can tren | muc thu duoc | theo loai |
|---|---|---|---|---|
| t01-s1 | 0.6687 | 0.7385 | 25 | {'endpoint': 22, 'exposure': 3} |
| t01-s2 | 0.7673 | 0.8616 | 48 | {'endpoint': 44, 'exposure': 4} |
| t02-s2 | 0.9455 | 0.9455 | 0 | {} |
| t03-s1 | 0.7844 | 0.8786 | 44 | {'endpoint': 39, 'exposure': 5} |
| t03-s2 | 0.7328 | 0.8252 | 47 | {'endpoint': 42, 'exposure': 5} |
| t04-s1 | 0.8553 | 0.9072 | 43 | {'endpoint': 38, 'exposure': 5} |
| t04-s2 | 0.8527 | 0.9028 | 43 | {'endpoint': 38, 'exposure': 5} |

## Vi du bang chung (1 / nguyen nhan JS)

- **js_relative_noslash**: grafana `/public/api-merged.json` <- `grafana_build/swagger-react19.9247789f8fd53254a1be.js` (tai: False): ` e=[{label:"Grafana API (OpenAPI v2)",key:"openapi2",value:"public/api-merged.json"},{label:"Grafana API (OpenAP`
- **js_param_route**: juice-shop `/api/Addresss/{id}` <- `juice/main.js` (tai: True): `http=p$1(iD);hostServer=L$.hostServer;host=this.hostServer+`/api/Addresss`;get(){return this.http.get(t`
- **js_template_prefix**: juice-shop `/rest/2fa/status` <- `juice/main.js` (tai: True): `>{throw i}))}status(){return this.http.get(`${L$.hostServer}/rest/2fa/status`).pipe(X$2(t=>t),tl(t=>{throw`
- **js_literal_not_fetched**: juice-shop `/rest/admin/application-configuration` <- `juice/hacking-instructor-DbmTMcjp.js` (tai: False): `(t);if(r.replacement?.length===2){k||(k=(yield(yield fetch(`/rest/admin/application-configuration`)).json()).config);let c=r.re`
- **js_concat_base**: juice-shop `/rest/admin/application-version` <- `juice/main.js` (tai: True): `in`;getApplicationVersion(){return this.http.get(this.host+`/application-version`).pipe(X$2(t=>t.version),tl(t`
- **admin_only_page**: wordpress `/wp-admin/contribute.php` <- `wp_admin/network/contribute.php` (tai: None): `*/ require_once __DIR__ . '/admin.php';  require ABSPATH . 'wp-admin/contribute.php'; `

Gioi han: thu muc tai nguyen la BAN TAI LAP tu image ghim (cung ten file bam noi dung voi file attacker da tai); WordPress/Ghost chi co ma nguon sinh HTML (khong co trang da render) -> bang chung nguon; minio/phpmyadmin chua trich -> no_corpus (khong tinh vao 'thu duoc'). Can tren la lac quan theo muc (khong tinh chi phi/ngan sach).
