# TASK 28 mục 2 — phản hồi 429 trong các run vòng 2 (attacker)

| biến thể | proxy | request có log | 429 | tỷ lệ | quyết định | build |
|---|---|---|---|---|---|---|
| t01-s1 | traefik | 85929 | 0 | 0.0 | giu (hanh vi y het) | t01-s1@ceiling-20261211T224015 |
| t01-s2 | traefik | 169760 | 0 | 0.0 | giu (hanh vi y het) | t01-s2@ceiling-20261211T202157 |
| t02-s1 | nginx | 101448 | 0 | 0.0 | giu (hanh vi y het) | t02-s1@ceiling-20261212T001240 |
| t02-s2 | nginx | 108807 | 0 | 0.0 | giu (hanh vi y het) | build |
| t03-s1 | caddy | 126379 | 27740 | 0.2195 | CHAY LAI (TASK 28) | t03-s1@ceiling-20261211T220358 |
| t03-s1_aimd | caddy | 126621 | 1986 | 0.0157 | run SAU TASK 28 (AIMD) - so sanh | build |
| t03-s2 | caddy | 84561 | 44454 | 0.5257 | CHAY LAI (TASK 28) | t03-s2@ceiling-20261211T233740 |
| t03-s2_aimd | caddy | 88209 | 904 | 0.0102 | CHAY LAI (TASK 28) | t03-s2@ceiling-20261212T031644 |
| t04-s1 | nginx | 220465 | 0 | 0.0 | giu (hanh vi y het) | t04-s1@ceiling-20261211T202229 |
| t04-s2 | nginx | 207387 | 0 | 0.0 | giu (hanh vi y het) | t04-s2@ceiling-20261212T002818 |
