# TASK 28 mục 2 — phản hồi 429 attacker nhận trong các run vòng 2 (log proxy + Zeek http.log)

| biến thể | máy | proxy | request có log | 429 | tỷ lệ | quyết định | build |
|---|---|---|---|---|---|---|---|
| t01-s1 | may-nha | traefik | 85929 | 0 | 0.0 | giu (hanh vi y het) | t01-s1@ceiling-20261211T224015 |
| t01-s2 | azure | traefik | 169760 | 0 | 0.0 | giu (hanh vi y het) | t01-s2@ceiling-20261211T202157 |
| t02-s1 | azure | nginx | 101448 | 0 | 0.0 | giu (hanh vi y het) | t02-s1@ceiling-20261212T001240 |
| t03-s1 | azure | caddy | 126379 | 27740 | 0.2195 | CHAY LAI (TASK 28) | t03-s1@ceiling-20261211T220358 |
| t03-s2 | may-nha | caddy | 84561 | 44454 | 0.5257 | CHAY LAI (TASK 28) | t03-s2@ceiling-20261211T233740 |
| t04-s1 | may-nha | nginx | 220465 | 0 | 0.0 | giu (hanh vi y het) | t04-s1@ceiling-20261211T202229 |
| t04-s2 | may-nha | nginx | 207387 | 0 | 0.0 | giu (hanh vi y het) | t04-s2@ceiling-20261212T002818 |

t02-s2 (Azure, đang chạy): bổ sung khi xong.
