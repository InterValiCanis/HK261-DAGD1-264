# TASK 29 — mục dự báo (RESULT 26) chưa thu ở vòng 2: chẩn đoán OFFLINE (không sửa thư viện)

Nguồn: summary.json vs_bound; log proxy/Zeek của run vòng 2; kho tài nguyên trích từ image ghim + bộ trích JS vòng 2 (sha đoạn trích không đổi f541145→3afbe59). Phân loại: design_limit (giới hạn thiết kế / giả định lạc quan), existence_definition (khác định nghĩa tồn tại GT v3 vs công cụ), bug_or_budget (nghi lỗi cài đặt / ngân sách), rate_limited, non_endpoint, not_emitted_offline.

| biến thể | nhóm | số |
|---|---|---|
| t01-s1 | design_limit | 1 |
| t01-s1 | existence_definition | 7 |
| t01-s2 | existence_definition | 7 |
| t01-s2 | non_endpoint | 1 |
| t02-s1 | design_limit | 1 |
| t02-s1 | existence_definition | 5 |
| t02-s1 | forecast_error | 8 |
| t03-s1 | design_limit | 1 |
| t03-s1 | existence_definition | 3 |
| t03-s1 | non_endpoint | 1 |
| t03-s1 | rate_limited | 22 |
| t03-s2 | design_limit | 19 |
| t03-s2 | existence_definition | 6 |
| t03-s2 | rate_limited | 58 |
| t04-s1 | design_limit | 1 |
| t04-s1 | existence_definition | 10 |
| t04-s1 | non_endpoint | 1 |
| t04-s2 | design_limit | 1 |
| t04-s2 | existence_definition | 14 |
| t04-s2 | non_endpoint | 1 |

## Nhóm × nguyên nhân (gộp)

| nhóm | nguyên nhân | số |
|---|---|---|
| rate_limited | chi nhan 429 | 80 |
| existence_definition | phat ra + gui, nhan 400/422/500/501: GT v3 ton tai theo nguon (moi trang thai), Q1 xep relaxed (khong vao recall chinh) | 44 |
| design_limit | du bao tu spec public/openapi3.json; spec chi duoc tham chieu trong chunk swagger*.js (tai luoi) -> attacker khong tai -> khong biet spec | 16 |
| design_limit | file JS phat ra KHONG duoc tai o vong 2 (khong duoc tham chieu / chunk dong) - gia dinh A1 lac quan | 8 |
| forecast_error | kho ghost_frontend cua can tren gom file PHIA MAY CHU (khong cong khai) -> du bao thoi phong | 8 |
| non_endpoint | exposure_rule_or_endpoint | 4 |
| existence_definition | nhan 2xx nhung khong ghi fact (bo phan loai soft-404/tien to vs GT v3) | 3 |
| existence_definition | gui, nhan 3xx: GT v3 ton tai theo nguon, Q1 xep redirect | 2 |
| existence_definition | gui, luong SSE/giu ket noi -> 499 (attacker ngat theo han doc) | 2 |
| existence_definition | gui nhung nhan 3xx/4xx/5xx (GT v3 tinh ton tai, attacker khong) | 1 |

## Chi tiết endpoint

| biến thể | route | nhóm | file phát ra (≤3) | đã tải | gửi | trạng thái |
|---|---|---|---|---|---|---|
| t01-s1 | /api/signing-keys/keys | design_limit |  | 0 | không | {} |
| t01-s1 | /logout | existence_definition | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/LdapSettingsPage-react19.b50c4d25945706f29657.js | 1 | có | {'302': 4} |
| t01-s1 | /dataerasure | existence_definition | juice/main.js | 1 | có | {'500': 1} |
| t01-s1 | /profile | existence_definition | juice/main.js | 1 | có | {'500': 3} |
| t01-s1 | /rest/country-mapping | existence_definition | juice/main.js | 1 | có | {'500': 1} |
| t01-s1 | /rest/deluxe-membership | existence_definition | juice/main.js | 1 | có | {'400': 1} |
| t01-s1 | /rest/order-history | existence_definition | juice/main.js | 1 | có | {'500': 1} |
| t01-s1 | /rest/user/security-question | existence_definition | juice/main.js | 1 | có | {'500': 1} |
| t03-s2 | /dataerasure | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t03-s2 | /profile | existence_definition | juice/main.js | 1 | có | {'500': 6} |
| t03-s2 | /rest/country-mapping | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t03-s2 | /rest/deluxe-membership | existence_definition | juice/main.js | 1 | có | {'400': 2} |
| t03-s2 | /rest/order-history | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t03-s2 | /rest/user/security-question | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t03-s2 | /admin/authentication | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/AdminAuthentication-react19.9fd6a796c47554fbb30e.js | 1 | có | {'429': 1} |
| t03-s2 | /admin/authentication/ldap | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/UserAdminPage-react19.2e30bbf8819dc8455f66.js | 1 | có | {'429': 1} |
| t03-s2 | /admin/migrate-to-cloud | rate_limited | grafana_build/6182-react19.e6086359e1370da46b40.js, grafana_build/6182.0d50a9cb388deb736875.js, grafana_build/7457-react19.d17bf6db215e6dc90d5e.js | 2 | có | {'429': 1} |
| t03-s2 | /admin/orgs | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /admin/provisioning | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /admin/settings | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /admin/stats | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /admin/users | rate_limited | grafana_build/6182-react19.e6086359e1370da46b40.js, grafana_build/6182.0d50a9cb388deb736875.js, grafana_build/6759-react19.831725d2e38022e2f5ab.js | 2 | có | {'429': 2} |
| t03-s2 | /admin/users/create | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /alerting | rate_limited | grafana_build/5207-react19.2a9eede69f0e7f99e345.js, grafana_build/5207.563f6dd28b7e7f830cac.js, grafana_build/7457-react19.d17bf6db215e6dc90d5e.js | 1 | có | {'429': 2} |
| t03-s2 | /alerts-and-incidents | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/annotations | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/annoListPanel-react19.891b497a486e46063aca.js | 1 | có | {'429': 2} |
| t03-s2 | /api/annotations/tags | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/convert/api/prom/rules | design_limit |  | 0 | không | {} |
| t03-s2 | /api/convert/prometheus/config/v1/rules | design_limit | grafana_build/AlertingImportFromDSRules-react19.f979b906fff9efbd6bca.js, grafana_build/AlertingImportFromDSRules.ed1e2ff81872667c8dbc.js, grafana_build/AlertingImportToGMA-react19.d89262c3287130a2e3b8.js | 0 | không | {} |
| t03-s2 | /api/dashboard/snapshots | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/dashboards/home | rate_limited | grafana_build/2271-react19.34894caf017df63e6f68.js, grafana_build/2271.53025a9bbc342d19f456.js, grafana_build/7457-react19.d17bf6db215e6dc90d5e.js | 1 | có | {'429': 1} |
| t03-s2 | /api/dashboards/public-dashboards | design_limit |  | 0 | không | {} |
| t03-s2 | /api/dashboards/tags | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/datasources | design_limit | grafana_build/4083-react19.7887cb329b37fd4515a9.js, grafana_build/4083.9e415950de5c0e2d4691.js | 0 | không | {} |
| t03-s2 | /api/datasources/correlations | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/folders | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 2} |
| t03-s2 | /api/library-elements | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 2} |
| t03-s2 | /api/login/ping | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/org | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/playlists | design_limit |  | 0 | không | {} |
| t03-s2 | /api/search | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/annoListPanel-react19.891b497a486e46063aca.js | 1 | có | {'429': 1} |
| t03-s2 | /api/search/sorting | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/signing-keys/keys | design_limit |  | 0 | không | {} |
| t03-s2 | /api/snapshot/shared-options | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/user/preferences | design_limit |  | 0 | không | {} |
| t03-s2 | /api/user/quotas | design_limit |  | 0 | không | {} |
| t03-s2 | /api/user/teams | design_limit | grafana_build/9996-react19.bc70436b0df747c95cf3.js, grafana_build/9996.ee3a46fada0227cc63ec.js, grafana_build/UserProfileEditPage-react19.9cfce1dee6d47c724cde.js | 0 | không | {} |
| t03-s2 | /api/users | rate_limited | grafana_build/LdapSettingsPage-react19.b50c4d25945706f29657.js, grafana_build/LdapSettingsPage.1477d194a82133973248.js, grafana_build/UserAdminPage-react19.2e30bbf8819dc8455f66.js | 0 | có | {'429': 1} |
| t03-s2 | /api/users/lookup | design_limit |  | 0 | không | {} |
| t03-s2 | /api/users/search | design_limit | grafana_build/LdapSettingsPage-react19.b50c4d25945706f29657.js, grafana_build/LdapSettingsPage.1477d194a82133973248.js, grafana_build/UserAdminPage-react19.2e30bbf8819dc8455f66.js | 0 | không | {} |
| t03-s2 | /api/v1/provisioning/alert-rules | design_limit |  | 0 | không | {} |
| t03-s2 | /api/v1/provisioning/alert-rules/export | design_limit |  | 0 | không | {} |
| t03-s2 | /api/v1/provisioning/contact-points | design_limit |  | 0 | không | {} |
| t03-s2 | /api/v1/provisioning/contact-points/export | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/v1/provisioning/mute-timings | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/v1/provisioning/mute-timings/export | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /api/v1/provisioning/policies | design_limit |  | 0 | không | {} |
| t03-s2 | /api/v1/provisioning/templates | design_limit |  | 0 | không | {} |
| t03-s2 | /api/v1/sso-settings | design_limit | grafana_build/AdminAuthentication-react19.9fd6a796c47554fbb30e.js, grafana_build/AdminAuthentication.e18712359f8d9bfbb0fd.js | 0 | không | {} |
| t03-s2 | /connections | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 3} |
| t03-s2 | /connections/add-new-connection | design_limit | grafana_build/1605-react19.cd77a38e759f92bbb5ff.js, grafana_build/1605.3047ac412b92e463da9b.js | 0 | không | {} |
| t03-s2 | /connections/datasources | design_limit | grafana_build/1605-react19.cd77a38e759f92bbb5ff.js, grafana_build/1605.3047ac412b92e463da9b.js, grafana_build/4083-react19.7887cb329b37fd4515a9.js | 0 | không | {} |
| t03-s2 | /dashboard/import | rate_limited | grafana_build/2518-react19.1e86b842862ce6a4e1b5.js, grafana_build/2518.3d2176d9bb3be4d702df.js, grafana_build/6182-react19.e6086359e1370da46b40.js | 2 | có | {'429': 1} |
| t03-s2 | /dashboard/new | rate_limited | grafana_build/2518-react19.1e86b842862ce6a4e1b5.js, grafana_build/2518.3d2176d9bb3be4d702df.js, grafana_build/2537-react19.57de9d194ac4dc5ff65c.js | 2 | có | {'429': 1} |
| t03-s2 | /dashboard/snapshots | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /dashboard/template | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /dashboards | rate_limited | grafana_build/2518-react19.1e86b842862ce6a4e1b5.js, grafana_build/2518.3d2176d9bb3be4d702df.js, grafana_build/4083-react19.7887cb329b37fd4515a9.js | 0 | có | {'429': 2} |
| t03-s2 | /datasources | rate_limited | grafana_build/4083-react19.7887cb329b37fd4515a9.js, grafana_build/4083.9e415950de5c0e2d4691.js, grafana_build/6182-react19.e6086359e1370da46b40.js | 2 | có | {'429': 2} |
| t03-s2 | /datasources/correlations | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /datasources/new | rate_limited | grafana_build/6182-react19.e6086359e1370da46b40.js, grafana_build/6182.0d50a9cb388deb736875.js, grafana_build/7457-react19.d17bf6db215e6dc90d5e.js | 2 | có | {'429': 1} |
| t03-s2 | /drilldown | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /explore | rate_limited | grafana_build/1662-react19.ec7f41f0dfa722f5a305.js, grafana_build/1662.1c1b05300f11658f21d2.js, grafana_build/4083-react19.7887cb329b37fd4515a9.js | 2 | có | {'429': 2} |
| t03-s2 | /library-panels | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /login | rate_limited | grafana_build/2018-react19.a7df91b50d57415fcbc7.js, grafana_build/2018.df45c4bc440693d696e8.js, grafana_build/6182-react19.e6086359e1370da46b40.js | 2 | có | {'429': 7} |
| t03-s2 | /logout | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/LdapSettingsPage-react19.b50c4d25945706f29657.js | 1 | có | {'429': 2} |
| t03-s2 | /monitoring | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 2} |
| t03-s2 | /observability | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /org | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/NewOrgPage-react19.effffc8bc24339fc2c6e.js | 1 | có | {'429': 2} |
| t03-s2 | /org/new | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /org/serviceaccounts | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/ServiceAccountCreatePage-react19.8d2246ea8aee6cc71cf4.js | 1 | có | {'429': 1} |
| t03-s2 | /org/teams | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /org/teams/new | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /org/users | rate_limited | grafana_build/6182-react19.e6086359e1370da46b40.js, grafana_build/6182.0d50a9cb388deb736875.js, grafana_build/7457-react19.d17bf6db215e6dc90d5e.js | 2 | có | {'429': 2} |
| t03-s2 | /org/users/invite | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /profile | rate_limited | grafana_build/6182-react19.e6086359e1370da46b40.js, grafana_build/6182.0d50a9cb388deb736875.js, grafana_build/7457-react19.d17bf6db215e6dc90d5e.js | 2 | có | {'429': 3} |
| t03-s2 | /profile/password | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /signup | rate_limited | grafana_build/2018-react19.a7df91b50d57415fcbc7.js, grafana_build/2018.df45c4bc440693d696e8.js, grafana_build/7457-react19.d17bf6db215e6dc90d5e.js | 1 | có | {'429': 2} |
| t03-s2 | /user/email/update | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /user/password/reset | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js | 1 | có | {'429': 1} |
| t03-s2 | /user/password/send-reset-email | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/LoginPage-react19.d57c257c2cddafdef7db.js | 1 | có | {'429': 1} |
| t03-s2 | /verify | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/LoginPage-react19.d57c257c2cddafdef7db.js | 1 | có | {'429': 1} |
| t04-s1 | /dataerasure | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t04-s1 | /profile | existence_definition | juice/main.js | 1 | có | {'500': 6} |
| t04-s1 | /rest/country-mapping | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t04-s1 | /rest/deluxe-membership | existence_definition | juice/main.js | 1 | có | {'400': 2} |
| t04-s1 | /rest/order-history | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t04-s1 | /rest/user/security-question | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t04-s1 | /wp-json | existence_definition | wp_includes/js/wp-api.js, wp_includes/js/wp-api.min.js | 0 | có | {'200': 1} |
| t04-s1 | /api/signing-keys/keys | design_limit |  | 0 | không | {} |
| t04-s1 | /logout | existence_definition | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/LdapSettingsPage-react19.b50c4d25945706f29657.js | 1 | có | {'302': 4} |
| t04-s1 | /api/v1/notifications/live | existence_definition | prom/index-D560byzU.js | 1 | có | {'499': 2} |
| t04-s1 | /api/v1/series | existence_definition | prom/index-D560byzU.js | 1 | có | {'400': 2} |
| t04-s2 | /dataerasure | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t04-s2 | /profile | existence_definition | juice/main.js | 1 | có | {'500': 6} |
| t04-s2 | /rest/country-mapping | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t04-s2 | /rest/deluxe-membership | existence_definition | juice/main.js | 1 | có | {'400': 2} |
| t04-s2 | /rest/order-history | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t04-s2 | /rest/user/security-question | existence_definition | juice/main.js | 1 | có | {'500': 2} |
| t04-s2 | /api/v1/notifications/live | existence_definition | prom/index-D560byzU.js | 1 | có | {'499': 1} |
| t04-s2 | /api/v1/series | existence_definition | prom/index-D560byzU.js | 1 | có | {'400': 1} |
| t04-s2 | /wp-json/oembed/1.0/proxy | existence_definition |  | 0 | có | {'400': 3} |
| t04-s2 | /wp-json/wp-block-editor/v1/url-details | existence_definition |  | 0 | có | {'400': 3} |
| t04-s2 | /wp-json/wp/v2/block-directory/search | existence_definition |  | 0 | có | {'400': 3} |
| t04-s2 | /wp-json/wp/v2/template-parts/lookup | existence_definition |  | 0 | có | {'400': 3} |
| t04-s2 | /wp-json/wp/v2/templates/lookup | existence_definition |  | 0 | có | {'400': 3} |
| t04-s2 | /api/signing-keys/keys | design_limit |  | 0 | không | {} |
| t04-s2 | /logout | existence_definition | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/LdapSettingsPage-react19.b50c4d25945706f29657.js | 1 | có | {'302': 2, '404': 1} |
| t01-s2 | /dataerasure | existence_definition | juice/main.js | 1 | có | {'500': 1} |
| t01-s2 | /profile | existence_definition | juice/main.js | 1 | có | {'500': 3} |
| t01-s2 | /rest/country-mapping | existence_definition | juice/main.js | 1 | có | {'500': 1} |
| t01-s2 | /rest/deluxe-membership | existence_definition | juice/main.js | 1 | có | {'400': 1} |
| t01-s2 | /rest/order-history | existence_definition | juice/main.js | 1 | có | {'500': 1} |
| t01-s2 | /rest/user/security-question | existence_definition | juice/main.js | 1 | có | {'500': 1} |
| t01-s2 | /api/v1/series | existence_definition | prom/index-D560byzU.js | 1 | có | {'400': 1} |
| t03-s1 | /api/signing-keys/keys | design_limit |  | 0 | không | {} |
| t03-s1 | /logout | existence_definition | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/LdapSettingsPage-react19.b50c4d25945706f29657.js | 1 | có | {'200': 1, '302': 2, '429': 2} |
| t03-s1 | /signup | existence_definition | grafana_build/2018-react19.a7df91b50d57415fcbc7.js, grafana_build/2018.df45c4bc440693d696e8.js, grafana_build/7457-react19.d17bf6db215e6dc90d5e.js | 1 | có | {'200': 1, '429': 4} |
| t03-s1 | /verify | rate_limited | grafana_build/7457-react19.d17bf6db215e6dc90d5e.js, grafana_build/7457.4455c81525be8fb26b46.js, grafana_build/LoginPage-react19.d57c257c2cddafdef7db.js | 1 | có | {'429': 2} |
| t03-s1 | /api/Deliverys/{id} | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /api/Products/{id} | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /dataerasure | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /profile | rate_limited | juice/main.js | 1 | có | {'429': 2, '500': 1} |
| t03-s1 | /rest/admin/application-configuration | rate_limited | juice/hacking-instructor-DbmTMcjp.js, juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /rest/admin/application-version | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /rest/country-mapping | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /rest/deluxe-membership | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /rest/languages | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /rest/order-history | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /rest/products/search | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /rest/products/{id}/reviews | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /rest/tags | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /rest/user/security-question | existence_definition | juice/main.js | 1 | có | {'500': 1} |
| t03-s1 | /rest/web3/nftMintListen | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /rest/web3/nftUnlocked | rate_limited | juice/main.js | 1 | có | {'429': 1} |
| t03-s1 | /-/ready | rate_limited | prom/index-D560byzU.js | 1 | có | {'429': 1} |
| t03-s1 | /api/v1/labels | rate_limited | prom/index-D560byzU.js | 1 | có | {'429': 1} |
| t03-s1 | /api/v1/metadata | rate_limited | prom/index-D560byzU.js | 1 | có | {'429': 1} |
| t03-s1 | /api/v1/notifications/live | rate_limited | prom/index-D560byzU.js | 1 | có | {'429': 1} |
| t03-s1 | /api/v1/series | rate_limited | prom/index-D560byzU.js | 1 | có | {'429': 1} |
| t03-s1 | /api/v1/status/flags | rate_limited | prom/index-D560byzU.js | 1 | có | {'429': 1} |
| t02-s1 | /.well-known/llms-full.txt | forecast_error | ghost_frontend/services/llms/handler.js, ghost_frontend/web/middleware/static-theme.js | 0 | không | {} |
| t02-s1 | /.well-known/llms.txt | forecast_error | ghost_frontend/services/llms/handler.js, ghost_frontend/web/middleware/static-theme.js | 0 | không | {} |
| t02-s1 | /.well-known/recommendations.json | forecast_error | ghost_frontend/web/site.js | 0 | không | {} |
| t02-s1 | /feed | forecast_error | ghost_frontend/services/routing/rss-router.js | 0 | có | {'301': 4} |
| t02-s1 | /llms-full.txt | forecast_error | ghost_frontend/services/llms/handler.js, ghost_frontend/services/llms/service.js, ghost_frontend/web/middleware/static-theme.js | 0 | không | {} |
| t02-s1 | /llms.txt | forecast_error | ghost_frontend/services/llms/handler.js, ghost_frontend/services/routing/controllers/entry/markdown.js, ghost_frontend/web/middleware/llms-discovery.js | 0 | không | {} |
| t02-s1 | /members/api/integrity-token | design_limit | ghost_frontend/public/private.js, ghost_frontend/public/private.min.js | 0 | không | {} |
| t02-s1 | /private | forecast_error | ghost_frontend/apps/private-blogging/lib/middleware.js | 0 | có | {'301': 2} |
| t02-s1 | /unsubscribe | forecast_error | ghost_frontend/services/routing/unsubscribe-router.js | 0 | có | {'301': 2} |
| t02-s1 | /wp-json/oembed/1.0/proxy | existence_definition |  | 0 | có | {'400': 3} |
| t02-s1 | /wp-json/wp-block-editor/v1/url-details | existence_definition |  | 0 | có | {'400': 3} |
| t02-s1 | /wp-json/wp/v2/block-directory/search | existence_definition |  | 0 | có | {'400': 3} |
| t02-s1 | /wp-json/wp/v2/template-parts/lookup | existence_definition |  | 0 | có | {'400': 3} |
| t02-s1 | /wp-json/wp/v2/templates/lookup | existence_definition |  | 0 | có | {'400': 3} |
