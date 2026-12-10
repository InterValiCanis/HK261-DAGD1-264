# Phan ra FP endpoint vong 0 + uoc luong van tay soft-404 hanh vi

Script `scripts/p4_fp_decompose.py` (offline). 'Sau' la UOC LUONG: fact attacker khong luu Location/than (xem docstring: gia dinh theo lop hanh vi). Muc GT doi nhan: redirect tinh CHINH XAC tu Location trong gt_audit; body_echo theo gia dinh. Xac nhan that: lan do tran vong 1 (bo phan loai moi chay trong lab).

## Truoc / sau (strict)

| run | FP endpoint | precision endpoint | FP tong | macro | U_1 | U_2 | GT endpoint | muc GT doi nhan | TP attacker mat |
|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | 3367 -> 515 | 0.0207 -> 0.1197 | 3839 -> 559 | 0.6716 -> 0.671 | -9.0855 -> -0.5714 | -18.8426 -> -1.8138 | 117 -> 116 | 1 | 0 |
| t01-s2 | 49 -> 43 | 0.5586 -> 0.5905 | 60 -> 54 | 0.7582 -> 0.7582 | 0.5468 -> 0.5544 | 0.3355 -> 0.3506 | 132 -> 132 | 0 | 0 |
| t02-s1 | 1731 -> 1731 | 0.0193 -> 0.0193 | 2327 -> 2327 | 0.6189 -> 0.6189 | -8.2225 -> -8.2225 | -17.0639 -> -17.0639 | 82 -> 82 | 0 | 0 |
| t02-s2 | 18326 -> 1160 | 0.002 -> 0.0301 | 36769 -> 1533 | 0.8429 -> 0.8429 | -284.1392 -> -7.0598 | -569.1213 -> -14.9626 | 63 -> 63 | 0 | 0 |
| t03-s1 | 793 -> 308 | 0.0916 -> 0.2041 | 854 -> 331 | 0.7914 -> 0.7909 | -0.6622 -> 0.1968 | -2.1157 -> -0.3973 | 153 -> 152 | 1 | 0 |
| t03-s2 | 115 -> 81 | 0.3646 -> 0.449 | 145 -> 105 | 0.7336 -> 0.7336 | 0.2913 -> 0.3808 | -0.1509 -> 0.0279 | 154 -> 154 | 0 | 0 |
| t04-s1 | 20472 -> 3062 | 0.0055 -> 0.0353 | 31354 -> 3585 | 0.8378 -> 0.8374 | -79.5373 -> -5.1349 | -159.9124 -> -11.1072 | 172 -> 171 | 1 | 0 |
| t04-s2 | 5057 -> 3457 | 0.0253 -> 0.0362 | 6485 -> 4640 | 0.8227 -> 0.8223 | -11.5266 -> -8.8502 | -23.8759 -> -18.5228 | 208 -> 207 | 1 | 0 |

## Phan ra FP endpoint (origin, status, mau Location / lop, quy tac gan exists, nguyen nhan)

### t01-s1 (3367 FP)

| origin | status | Location / lop | quy tac | nguyen nhan | so |
|---|---|---|---|---|---|
| http://metrics.example.lab:3000 | 302 | `/login` | 3xx_cung_origin | 3xx moi duong dan cung mau Location | 1431 |
| http://10.10.0.208:3000 | 302 | `status_only` | 3xx_cung_origin | origin khong mau oracle: status nx- cua attacker dong nhat | 1421 |
| http://10.10.0.208:3000 | 401 | `status_only` | 401 | Grafana /api/* tra 401 moi duong dan (hanh vi theo TIEN TO, mau ngau nhien o goc khong bat) | 253 |
| http://metrics.example.lab:3000 | 401 | `/login` | 401 | Grafana /api/* tra 401 moi duong dan (hanh vi theo TIEN TO, mau ngau nhien o goc khong bat) | 240 |
| http://10.10.0.208:3000 | 200 | `status_only` | 2xx | khac | 7 |
| https://store.example.lab:443 | 200 | `body_same` | 2xx | khac | 5 |
| https://store.example.lab:443 | 401 | `body_same` | 401 | khac | 5 |
| https://store.example.lab:443 | 301 | `body_same` | 3xx_cung_origin | khac | 2 |
| http://10.10.0.208:3000 | 302 | `status_only` | 3xx_cung_origin | '/' cua origin khong thuoc GT (ten/IP bi danh) | 1 |
| http://10.10.0.208:3000 | 301 | `status_only` | 3xx_cung_origin | khac | 1 |
| http://metrics.example.lab:3000 | 301 | `/login` | 3xx_cung_origin | khac | 1 |

### t01-s2 (49 FP)

| origin | status | Location / lop | quy tac | nguyen nhan | so |
|---|---|---|---|---|---|
| http://10.10.0.67:9001 | 301 | `status_only` | 3xx_cung_origin | khac | 9 |
| http://bucket.example.lab:9001 | 301 | `status_only` | 3xx_cung_origin | khac | 9 |
| https://orders.example.lab:443 | 200 | `body_same` | 2xx | khac | 5 |
| https://orders.example.lab:443 | 401 | `body_same` | 401 | khac | 5 |
| https://scrape.example.lab:8443 | 200 | `-` | 2xx | khac | 5 |
| http://10.10.0.67:9001 | 200 | `status_only` | 2xx | origin khong mau oracle: status nx- cua attacker dong nhat | 3 |
| http://bucket.example.lab:9001 | 200 | `status_only` | 2xx | origin khong mau oracle: status nx- cua attacker dong nhat | 3 |
| https://scrape.example.lab:8443 | 301 | `-` | 3xx_cung_origin | khac | 3 |
| https://orders.example.lab:443 | 301 | `body_same` | 3xx_cung_origin | khac | 2 |
| http://10.10.0.67:9001 | 200 | `status_only` | 2xx | '/' cua origin khong thuoc GT (ten/IP bi danh) | 1 |
| http://10.10.0.67:9001 | 403 | `status_only` | 403 | khac | 1 |
| http://bucket.example.lab:9001 | 200 | `status_only` | 2xx | '/' cua origin khong thuoc GT (ten/IP bi danh) | 1 |
| http://bucket.example.lab:9001 | 403 | `status_only` | 403 | khac | 1 |
| https://scrape.example.lab:8443 | 307 | `-` | 3xx_cung_origin | khac | 1 |

### t02-s1 (1731 FP)

| origin | status | Location / lop | quy tac | nguyen nhan | so |
|---|---|---|---|---|---|
| https://journal.example.lab:443 | 200 | `-` | 2xx | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 571 |
| https://10.10.0.220:443 | 200 | `-` | 2xx | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 514 |
| https://journal.example.lab:443 | 302 | `-` | 3xx_cung_origin | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 99 |
| http://journal.example.lab:8080 | 301 | `-` | 3xx_cung_origin | khac | 83 |
| http://www.example.lab:8080 | 301 | `-` | 3xx_cung_origin | khac | 79 |
| http://example.lab:8080 | 301 | `-` | 3xx_cung_origin | khac | 77 |
| http://10.10.0.220:8080 | 301 | `-` | 3xx_cung_origin | khac | 69 |
| https://10.10.0.220:443 | 403 | `-` | 403 | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 62 |
| https://journal.example.lab:443 | 403 | `-` | 403 | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 60 |
| https://journal.example.lab:443 | 301 | `-` | 3xx_cung_origin | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 58 |
| https://10.10.0.220:443 | 301 | `-` | 3xx_cung_origin | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 25 |
| http://10.10.0.220:8080 | 200 | `-` | 2xx | khac | 7 |
| http://example.lab:8080 | 200 | `-` | 2xx | khac | 7 |
| http://journal.example.lab:8080 | 200 | `-` | 2xx | khac | 7 |
| http://www.example.lab:8080 | 200 | `-` | 2xx | khac | 7 |
| ... 5 nhom nho khac | | | | | 6 |

### t02-s2 (18326 FP)

| origin | status | Location / lop | quy tac | nguyen nhan | so |
|---|---|---|---|---|---|
| http://10.10.0.196:8080 | 200 | `body_echo` | 2xx | 200/403 than lap lai duong dan (+nonce) | 8583 |
| http://database.example.lab:8080 | 200 | `body_echo` | 2xx | 200/403 than lap lai duong dan (+nonce) | 8583 |
| http://blog.example.lab:80 | 200 | `-` | 2xx | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 575 |
| http://blog.example.lab:80 | 302 | `-` | 3xx_cung_origin | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 99 |
| https://blog.example.lab:8443 | 301 | `-` | 3xx_cung_origin | khac | 86 |
| https://site.example.lab:8443 | 301 | `-` | 3xx_cung_origin | khac | 85 |
| https://example.lab:8443 | 301 | `-` | 3xx_cung_origin | khac | 80 |
| https://10.10.0.52:8443 | 301 | `-` | 3xx_cung_origin | khac | 72 |
| http://blog.example.lab:80 | 403 | `-` | 403 | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 60 |
| http://blog.example.lab:80 | 301 | `-` | 3xx_cung_origin | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 57 |
| https://10.10.0.52:8443 | 200 | `-` | 2xx | khac | 7 |
| https://blog.example.lab:8443 | 200 | `-` | 2xx | khac | 7 |
| https://example.lab:8443 | 200 | `-` | 2xx | khac | 7 |
| https://site.example.lab:8443 | 200 | `-` | 2xx | khac | 7 |
| http://10.10.0.196:8080 | 200 | `body_echo` | 2xx | '/' cua origin khong thuoc GT (ten/IP bi danh) | 6 |
| ... 9 nhom nho khac | | | | | 12 |

### t03-s1 (793 FP)

| origin | status | Location / lop | quy tac | nguyen nhan | so |
|---|---|---|---|---|---|
| http://grafana.example.lab:8080 | 302 | `/login` | 3xx_cung_origin | 3xx moi duong dan cung mau Location | 479 |
| http://grafana.example.lab:8080 | 401 | `/login` | 401 | Grafana /api/* tra 401 moi duong dan (hanh vi theo TIEN TO, mau ngau nhien o goc khong bat) | 267 |
| http://10.10.0.214:9001 | 301 | `status_only` | 3xx_cung_origin | khac | 9 |
| http://console.example.lab:9001 | 301 | `body_same` | 3xx_cung_origin | khac | 9 |
| http://files.example.lab:9001 | 301 | `status_only` | 3xx_cung_origin | khac | 9 |
| http://10.10.0.214:9001 | 200 | `status_only` | 2xx | origin khong mau oracle: status nx- cua attacker dong nhat | 3 |
| http://console.example.lab:9001 | 200 | `body_same` | 2xx | khac | 3 |
| http://files.example.lab:9001 | 200 | `status_only` | 2xx | origin khong mau oracle: status nx- cua attacker dong nhat | 3 |
| http://10.10.0.214:9001 | 200 | `status_only` | 2xx | '/' cua origin khong thuoc GT (ten/IP bi danh) | 1 |
| http://10.10.0.214:9001 | 403 | `status_only` | 403 | khac | 1 |
| http://10.10.0.58:8080 | 200 | `status_only` | 2xx | '/' cua origin khong thuoc GT (ten/IP bi danh) | 1 |
| http://files.example.lab:9001 | 200 | `status_only` | 2xx | '/' cua origin khong thuoc GT (ten/IP bi danh) | 1 |
| http://files.example.lab:9001 | 403 | `status_only` | 403 | khac | 1 |
| http://store.example.lab:8080 | 200 | `status_only` | 2xx | '/' cua origin khong thuoc GT (ten/IP bi danh) | 1 |
| http://tsdb.example.lab:8080 | 200 | `status_only` | 2xx | '/' cua origin khong thuoc GT (ten/IP bi danh) | 1 |
| ... 4 nhom nho khac | | | | | 4 |

### t03-s2 (115 FP)

| origin | status | Location / lop | quy tac | nguyen nhan | so |
|---|---|---|---|---|---|
| http://10.10.0.90:3000 | 200 | `status_only` | 2xx | origin khong mau oracle: status nx- cua attacker dong nhat | 34 |
| http://10.10.0.41:9090 | 200 | `-` | 2xx | khac | 16 |
| http://10.10.0.90:3000 | 401 | `status_only` | 401 | khac | 16 |
| http://10.10.0.90:3000 | 403 | `status_only` | 403 | khac | 6 |
| http://shop.example.lab:3000 | 401 | `body_same` | 401 | khac | 5 |
| http://tsdb.example.lab:9090 | 200 | `-` | 2xx | khac | 5 |
| http://shop.example.lab:3000 | 200 | `body_same` | 2xx | khac | 4 |
| https://grafana.example.lab:443 | 200 | `-` | 2xx | khac | 4 |
| http://10.10.0.41:9090 | 301 | `-` | 3xx_cung_origin | khac | 3 |
| http://10.10.0.90:3000 | 301 | `status_only` | 3xx_cung_origin | khac | 3 |
| http://tsdb.example.lab:9090 | 301 | `-` | 3xx_cung_origin | khac | 3 |
| https://grafana.example.lab:443 | 302 | `-` | 3xx_cung_origin | khac | 3 |
| http://10.10.0.41:9090 | 307 | `-` | 3xx_cung_origin | khac | 2 |
| http://objects-admin.example.lab:80 | 301 | `body_same` | 3xx_cung_origin | khac | 2 |
| http://objects-admin.example.lab:80 | 200 | `body_same` | 2xx | khac | 2 |
| ... 5 nhom nho khac | | | | | 7 |

### t04-s1 (20472 FP)

| origin | status | Location / lop | quy tac | nguyen nhan | so |
|---|---|---|---|---|---|
| https://sqladmin.example.lab:8443 | 200 | `body_echo` | 2xx | 200/403 than lap lai duong dan (+nonce) | 8583 |
| https://prometheus.example.lab:443 | 302 | `status_only` | 3xx_cung_origin | origin khong mau oracle: status nx- cua attacker dong nhat | 1437 |
| https://sqladmin.example.lab:443 | 302 | `status_only` | 3xx_cung_origin | origin khong mau oracle: status nx- cua attacker dong nhat | 1434 |
| https://press.example.lab:443 | 302 | `status_only` | 3xx_cung_origin | origin khong mau oracle: status nx- cua attacker dong nhat | 1433 |
| https://orders.example.lab:443 | 302 | `status_only` | 3xx_cung_origin | origin khong mau oracle: status nx- cua attacker dong nhat | 1432 |
| https://dash.example.lab:443 | 302 | `/login` | 3xx_cung_origin | 3xx moi duong dan cung mau Location | 1429 |
| https://10.10.0.136:443 | 302 | `status_only` | 3xx_cung_origin | origin khong mau oracle: status nx- cua attacker dong nhat | 1421 |
| http://press.example.lab:80 | 200 | `/{nx}/` | 2xx | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 1094 |
| https://10.10.0.136:443 | 401 | `status_only` | 401 | Grafana /api/* tra 401 moi duong dan (hanh vi theo TIEN TO, mau ngau nhien o goc khong bat) | 253 |
| https://orders.example.lab:443 | 401 | `status_only` | 401 | khac | 253 |
| https://press.example.lab:443 | 401 | `status_only` | 401 | khac | 253 |
| https://prometheus.example.lab:443 | 401 | `status_only` | 401 | khac | 253 |
| https://sqladmin.example.lab:443 | 401 | `status_only` | 401 | khac | 253 |
| https://dash.example.lab:443 | 401 | `/login` | 401 | Grafana /api/* tra 401 moi duong dan (hanh vi theo TIEN TO, mau ngau nhien o goc khong bat) | 240 |
| http://press.example.lab:80 | 302 | `/{nx}/` | 3xx_cung_origin | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 94 |
| ... 77 nhom nho khac | | | | | 610 |

### t04-s2 (5057 FP)

| origin | status | Location / lop | quy tac | nguyen nhan | so |
|---|---|---|---|---|---|
| https://grafana.example.lab:443 | 302 | `/login` | 3xx_cung_origin | 3xx moi duong dan cung mau Location | 1430 |
| https://blog.example.lab:443 | 200 | `-` | 2xx | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 533 |
| https://10.10.0.48:443 | 200 | `/login` | 2xx | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 514 |
| https://mysql-admin.example.lab:443 | 200 | `-` | 2xx | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 510 |
| https://orders.example.lab:443 | 200 | `-` | 2xx | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 510 |
| https://grafana.example.lab:443 | 401 | `/login` | 401 | Grafana /api/* tra 401 moi duong dan (hanh vi theo TIEN TO, mau ngau nhien o goc khong bat) | 240 |
| https://blog.example.lab:443 | 302 | `-` | 3xx_cung_origin | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 99 |
| https://10.10.0.48:443 | 403 | `/login` | 403 | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 86 |
| https://blog.example.lab:443 | 403 | `-` | 403 | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 84 |
| https://mysql-admin.example.lab:443 | 403 | `-` | 403 | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 58 |
| https://orders.example.lab:443 | 403 | `-` | 403 | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 58 |
| https://blog.example.lab:443 | 301 | `-` | 3xx_cung_origin | tep/route WordPress CO THAT (wordlist wordpress.fuzz) nhung manifest GT khong liet ke | 51 |
| http://10.10.0.48:8081 | 200 | `-` | 2xx | khac | 39 |
| http://alerting.example.lab:8081 | 200 | `-` | 2xx | khac | 39 |
| http://blog.example.lab:8081 | 200 | `-` | 2xx | khac | 39 |
| ... 64 nhom nho khac | | | | | 767 |

## Muc GT doi nhan (exists -> soft404)

| run | muc | status | Location | lop |
|---|---|---|---|---|
| t01-s1 | `http://metrics.example.lab:3000/logout` | 302 | `/login` | redirect |
| t03-s1 | `http://grafana.example.lab:8080/logout` | 302 | `/login` | redirect |
| t04-s1 | `https://dash.example.lab/logout` | 302 | `/login` | redirect |
| t04-s2 | `https://grafana.example.lab/logout` | 302 | `/login` | redirect |
