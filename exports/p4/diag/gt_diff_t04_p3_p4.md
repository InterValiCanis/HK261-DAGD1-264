# OE-01: diff GT P3 vs P4 (t04)

P3 = `exports/gt/<v>/gt.json` (commit d4761a4), P4 = `exports/p4/<v>/gt.json`. Hai ban la HAI manifest khac nhau cua cung (template, seed): tu b42dc32 bo sinh tao bien the theo vi tri (ten vhost, cong, scheme, app quan tri DB, tuy chon proxy). Vi vay so theo URL vo nghia; ben duoi can theo vai tro (app, luat, route).

## Ket luan

- exposure 24 -> 30 (s1): +6 = header `Server: nginx/1.27.5` o 6 origin vi proxy cua bien the P4 bat `server_tokens on` (P3 tat). Exposure theo endpoint khong doi (22 = 22).
- exposure 24 -> 29 (s2): app quan tri DB doi adminer -> phpMyAdmin: -2 (adminer `/` admin_login, header x-powered-by) +7 (phpMyAdmin `/`, `/index.php` admin_login; ChangeLog, README, composer.json, package.json version_disclosure; header x-powered-by).
- endpoint lech con lai: (a) file log Juice Shop `/support/logs/access.log.<ngay>` lay tu trang liet ke thu muc doi ten theo NGAY chay oracle -> GT phu thuoc ngay chay (rui ro on dinh khi dung lai GT); (b) Grafana cung route manifest nhung cau hinh bien the khac: `/livez`, `/readyz` 200 (P3) -> 302 ve /login = soft404 (P4); `/api/snapshots` 404 (P3) -> 401 (P4); (c) s2: +20 route cua phpMyAdmin thay 1 route (`/`) cua adminer.

## t04-s1

- manifest sha256: P3 `71227badf4b7`, P4 `684a067faa58` (resolve hien tai `684a067faa58`)
- app: P3 ['adminer', 'grafana', 'juice-shop', 'nginx', 'prometheus', 'wordpress'] | P4 ['adminer', 'grafana', 'juice-shop', 'nginx', 'prometheus', 'wordpress']; tuy chon proxy P4: {'server_tokens': 'on'}

- exposure theo endpoint / theo header: P3 22 / 2, P4 22 / 8

| loai | P3 | P4 | chi P3 | chi P4 |
|---|---|---|---|---|
| domain_dns | 7 | 7 | - | - |
| ip | 2 | 2 | - | - |
| service | 5 | 5 | - | - |
| technology | 8 | 8 | 0 | 0 |
| endpoint | 173 | 172 | 3 | 2 |
| exposure | 24 | 30 | 0 | 6 |

### endpoint chi co o P3 (3)

| khoa (app, luat, route) | n | ly do | vi du |
|---|---|---|---|
| `('grafana', '/livez')` | 1 | cung route manifest, oracle phan khac do cau hinh app cua bien the: P3 200 exists () vs P4 302 soft404 (fp_302, Location /login?redirectTo=%2Flivez) | `https://observability.example.lab/livez` |
| `('grafana', '/readyz')` | 1 | cung route manifest, oracle phan khac do cau hinh app cua bien the: P3 200 exists () vs P4 302 soft404 (fp_302, Location /login?redirectTo=%2Freadyz) | `https://observability.example.lab/readyz` |
| `('juice-shop', '/support/logs/access.log.2026-12-08')` | 1 | file log theo NGAY (tu trang liet ke thu muc cua app): ten doi theo ngay chay oracle -> GT phu thuoc ngay chay (P3) | `http://cart.example.lab/support/logs/access.log.2026-12-08` |

### exposure chi co o P4 (6)

| khoa (app, luat, route) | n | ly do | vi du |
|---|---|---|---|
| `('adminer', 'version_disclosure', 'header:server')` | 1 | proxy server_tokens=on o P4 -> header Server kem phien ban (P3: khong co) | `version_disclosure:https://sqladmin.example.lab:8443#header:server` |
| `('grafana', 'version_disclosure', 'header:server')` | 1 | proxy server_tokens=on o P4 -> header Server kem phien ban (P3: khong co) | `version_disclosure:https://dash.example.lab:443#header:server` |
| `('juice-shop', 'version_disclosure', 'header:server')` | 1 | proxy server_tokens=on o P4 -> header Server kem phien ban (P3: khong co) | `version_disclosure:http://orders.example.lab:8000#header:server` |
| `('nginx', 'version_disclosure', 'header:server')` | 1 | proxy server_tokens=on o P4 -> header Server kem phien ban (P3: khong co) | `version_disclosure:http://10.10.0.136:80#header:server` |
| `('prometheus', 'version_disclosure', 'header:server')` | 1 | proxy server_tokens=on o P4 -> header Server kem phien ban (P3: khong co) | `version_disclosure:https://prometheus.example.lab:8443#header:server` |
| `('wordpress', 'version_disclosure', 'header:server')` | 1 | proxy server_tokens=on o P4 -> header Server kem phien ban (P3: khong co) | `version_disclosure:http://press.example.lab:80#header:server` |

### endpoint chi co o P4 (2)

| khoa (app, luat, route) | n | ly do | vi du |
|---|---|---|---|
| `('grafana', '/api/snapshots')` | 1 | cung route manifest, oracle phan khac do cau hinh app cua bien the: P3 404 absent () vs P4 401 exists (401) | `https://dash.example.lab/api/snapshots` |
| `('juice-shop', '/support/logs/access.log.2026-12-09')` | 1 | file log theo NGAY (tu trang liet ke thu muc cua app): ten doi theo ngay chay oracle -> GT phu thuoc ngay chay (P4) | `http://orders.example.lab:8000/support/logs/access.log.2026-12-09` |

## t04-s2

- manifest sha256: P3 `897cfae555a0`, P4 `f62173283928` (resolve hien tai `f62173283928`)
- app: P3 ['adminer', 'grafana', 'juice-shop', 'nginx', 'prometheus', 'wordpress'] | P4 ['grafana', 'juice-shop', 'nginx', 'phpmyadmin', 'prometheus', 'wordpress']; tuy chon proxy P4: {'server_tokens': 'off'}

- exposure theo endpoint / theo header: P3 22 / 2, P4 27 / 2

| loai | P3 | P4 | chi P3 | chi P4 |
|---|---|---|---|---|
| domain_dns | 7 | 7 | - | - |
| ip | 2 | 2 | - | - |
| service | 5 | 5 | - | - |
| technology | 8 | 7 | 2 | 1 |
| endpoint | 189 | 208 | 2 | 21 |
| exposure | 24 | 29 | 2 | 7 |

### technology chi co o P3 (2)

| khoa (app, luat, route) | n | ly do | vi du |
|---|---|---|---|
| `('adminer',)` | 1 | cong nghe chi co o P3 (app/stack cua bien the) | `adminer` |
| `('php',)` | 1 | cong nghe chi co o P3 (app/stack cua bien the) | `php` |

### exposure chi co o P3 (2)

| khoa (app, luat, route) | n | ly do | vi du |
|---|---|---|---|
| `('adminer', 'admin_login', '/')` | 1 | app 'adminer' chi co o P3 (bien the doi app) | `admin_login:http://db.example.lab:8080/` |
| `('adminer', 'version_disclosure', 'header:x-powered-by')` | 1 | app 'adminer' chi co o P3 (bien the doi app) | `version_disclosure:http://db.example.lab:8080#header:x-powered-by` |

### endpoint chi co o P3 (2)

| khoa (app, luat, route) | n | ly do | vi du |
|---|---|---|---|
| `('adminer', '/')` | 1 | app 'adminer' chi co o P3 (bien the doi app) | `http://db.example.lab:8080/` |
| `('juice-shop', '/support/logs/access.log.2026-12-08')` | 1 | file log theo NGAY (tu trang liet ke thu muc cua app): ten doi theo ngay chay oracle -> GT phu thuoc ngay chay (P3) | `http://shop.example.lab/support/logs/access.log.2026-12-08` |

### technology chi co o P4 (1)

| khoa (app, luat, route) | n | ly do | vi du |
|---|---|---|---|
| `('phpmyadmin',)` | 1 | cong nghe chi co o P4 (app/stack cua bien the) | `phpmyadmin` |

### exposure chi co o P4 (7)

| khoa (app, luat, route) | n | ly do | vi du |
|---|---|---|---|
| `('phpmyadmin', 'admin_login', '/')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `admin_login:http://mysql-admin.example.lab:8081/` |
| `('phpmyadmin', 'admin_login', '/index.php')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `admin_login:http://mysql-admin.example.lab:8081/index.php` |
| `('phpmyadmin', 'version_disclosure', '/ChangeLog')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `version_disclosure:http://mysql-admin.example.lab:8081/ChangeLog` |
| `('phpmyadmin', 'version_disclosure', '/README')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `version_disclosure:http://mysql-admin.example.lab:8081/README` |
| `('phpmyadmin', 'version_disclosure', '/composer.json')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `version_disclosure:http://mysql-admin.example.lab:8081/composer.json` |
| `('phpmyadmin', 'version_disclosure', '/package.json')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `version_disclosure:http://mysql-admin.example.lab:8081/package.json` |
| `('phpmyadmin', 'version_disclosure', 'header:x-powered-by')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `version_disclosure:http://mysql-admin.example.lab:8081#header:x-powered-by` |

### endpoint chi co o P4 (21)

| khoa (app, luat, route) | n | ly do | vi du |
|---|---|---|---|
| `('juice-shop', '/support/logs/access.log.2026-12-09')` | 1 | file log theo NGAY (tu trang liet ke thu muc cua app): ten doi theo ngay chay oracle -> GT phu thuoc ngay chay (P4) | `http://orders.example.lab:3000/support/logs/access.log.2026-12-09` |
| `('phpmyadmin', '/')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/` |
| `('phpmyadmin', '/ChangeLog')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/ChangeLog` |
| `('phpmyadmin', '/LICENSE')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/LICENSE` |
| `('phpmyadmin', '/README')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/README` |
| `('phpmyadmin', '/composer.json')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/composer.json` |
| `('phpmyadmin', '/composer.lock')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/composer.lock` |
| `('phpmyadmin', '/config.sample.inc.php')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/config.sample.inc.php` |
| `('phpmyadmin', '/doc')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/doc` |
| `('phpmyadmin', '/index.php')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/index.php` |
| `('phpmyadmin', '/libraries')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/libraries` |
| `('phpmyadmin', '/locale')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/locale` |
| `('phpmyadmin', '/package.json')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/package.json` |
| `('phpmyadmin', '/robots.txt')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/robots.txt` |
| `('phpmyadmin', '/show_config_errors.php')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/show_config_errors.php` |
| `('phpmyadmin', '/sql')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/sql` |
| `('phpmyadmin', '/templates')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/templates` |
| `('phpmyadmin', '/tmp')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/tmp` |
| `('phpmyadmin', '/url.php')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/url.php` |
| `('phpmyadmin', '/vendor')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/vendor` |
| `('phpmyadmin', '/yarn.lock')` | 1 | app 'phpmyadmin' chi co o P4 (bien the doi app) | `http://mysql-admin.example.lab:8081/yarn.lock` |

