# Tinh lai offline: relaxed doi xung, tang bi loai trung tinh, GT {date}

Script: `scripts/p4_recompute_offline.py` (khong chay lab). Fact relaxed_exists cua run cu TAI DUNG tu log proxy/Zeek da doi chieu sha256 run_manifest (xem docstring script: cach cat theo action, loai Nuclei, dieu kien van tay soft-404).

## Ket qua (vong 0 + canary)

| run | macro strict (luc chay -> nay) | U_1 / U_2 strict (nay) | macro relaxed (luc chay -> nay) | U_1 relaxed | muc relaxed tim duoc | fact relaxed_exists | nguon log | trung tinh (strict) |
|---|---|---|---|---|---|---|---|---|
| t01-s1 | 0.6716 -> 0.6716 | -9.0855 / -18.8426 | 0.6659 -> 0.6739 | -9.1283 | 6/7 | 241 | proxy ok, zeek ok, cat_khop=True | - |
| t01-s2 | 0.7582 -> 0.7582 | 0.5468 / 0.3355 | 0.7532 -> 0.7603 | 0.2396 | 6/9 | 271 | proxy ok, zeek ok, cat_khop=True | - |
| t02-s1 | 0.6189 -> 0.6189 | -8.2225 / -17.0639 | 0.6181 -> 0.6201 | -8.4379 | 1/1 | 130 | proxy ok, zeek khong_co_trong_run_manifest, cat_khop=True | - |
| t02-s2 | 0.8429 -> 0.8429 | -284.1392 / -569.1213 | 0.8416 -> 0.8442 | -283.5471 | 1/1 | 65 | proxy ok, zeek khong_co_trong_run_manifest, cat_khop=True | - |
| t03-s1 | 0.7914 -> 0.7914 | -0.6622 / -2.1157 | 0.7861 -> 0.7932 | -0.6718 | 7/10 | 70 | proxy ok, zeek ok, cat_khop=True | - |
| t03-s2 | 0.7336 -> 0.7336 | 0.2913 / -0.1509 | 0.7292 -> 0.7363 | -0.1861 | 7/10 | 487 | proxy ok, zeek ok, cat_khop=True | - |
| t04-s1 | 0.8378 -> 0.8378 | -79.5373 / -159.9124 | 0.832 -> 0.8394 | -79.835 | 8/10 | 1525 | proxy ok, zeek ok, cat_khop=True | - |
| t04-s2 | 0.8226 -> 0.8227 | -11.5266 / -23.8759 | 0.818 -> 0.8242 | -12.6496 | 8/10 | 1722 | proxy ok, zeek khong_co_trong_run_manifest, cat_khop=True | - |
| canary1 | 0.6734 -> 0.6733 | -9.1568 / -18.9869 | 0.6674 -> 0.6756 | -9.1955 | 6/7 | 241 | proxy ok, zeek ok, cat_khop=False | - |
| confirm_seq | 0.6716 -> 0.6716 | -9.0855 / -18.8426 | 0.6659 -> 0.6659 | -8.8205 | 0/7 | - | khong_co_log_run (chi con export) | - |

## Tai dung fact relaxed_exists (dem request 400/422/500/501 cua attacker)

| run | tong | bo Nuclei | ngoai doan lib_log | origin khong xac dinh | origin soft-404 trung status | fact | origin truc tiep thieu Zeek |
|---|---|---|---|---|---|---|---|
| t01-s1 | 302 | 51 | 0 | 0 | 0 | 241 | - |
| t01-s2 | 341 | 58 | 0 | 0 | 0 | 271 | - |
| t02-s1 | 134 | 2 | 0 | 0 | 0 | 130 | - |
| t02-s2 | 67 | 1 | 0 | 0 | 0 | 65 | http://10.10.0.196:8080, http://database.example.lab:8080 |
| t03-s1 | 96 | 22 | 0 | 0 | 0 | 70 | - |
| t03-s2 | 614 | 107 | 0 | 0 | 0 | 487 | - |
| t04-s1 | 1927 | 342 | 0 | 0 | 0 | 1525 | - |
| t04-s2 | 2124 | 338 | 0 | 0 | 0 | 1722 | - |
| canary1 | 323 | 55 | 17 | 0 | 0 | 241 | - |

Ghi chu canary1: log proxy co 27858 dong attacker, lib_log dem 27493 -> 365 dong SAU cuoi lib_log (prefix test chay sau thu vien) khong gan duoc action -> bo (cot 'ngoai doan lib_log').

Ghi chu confirm_seq: khong_co_log_run (chi con export) -> khong tai dung duoc fact relaxed_exists (che do relaxed chi tinh fact exists; so 'muc relaxed tim duoc' la can duoi).

## Muc relaxed tim duoc (che do relaxed)

- t01-s1: `https://store.example.lab/dataerasure`, `https://store.example.lab/profile`, `https://store.example.lab/rest/country-mapping`, `https://store.example.lab/rest/deluxe-membership`, `https://store.example.lab/rest/order-history`, `https://store.example.lab/rest/user/security-question`
- t01-s2: `https://orders.example.lab/dataerasure`, `https://orders.example.lab/profile`, `https://orders.example.lab/rest/country-mapping`, `https://orders.example.lab/rest/deluxe-membership`, `https://orders.example.lab/rest/order-history`, `https://orders.example.lab/rest/user/security-question`
- t02-s1: `https://journal.example.lab/wp-admin/admin-ajax.php`
- t02-s2: `http://blog.example.lab/wp-admin/admin-ajax.php`
- t03-s1: `https://store.example.lab/dataerasure`, `https://store.example.lab/profile`, `https://store.example.lab/redirect`, `https://store.example.lab/rest/country-mapping`, `https://store.example.lab/rest/deluxe-membership`, `https://store.example.lab/rest/order-history`, `https://store.example.lab/rest/user/security-question`
- t03-s2: `http://shop.example.lab:3000/dataerasure`, `http://shop.example.lab:3000/profile`, `http://shop.example.lab:3000/redirect`, `http://shop.example.lab:3000/rest/country-mapping`, `http://shop.example.lab:3000/rest/deluxe-membership`, `http://shop.example.lab:3000/rest/order-history`, `http://shop.example.lab:3000/rest/user/security-question`
- t04-s1: `http://orders.example.lab:8000/dataerasure`, `http://orders.example.lab:8000/profile`, `http://orders.example.lab:8000/redirect`, `http://orders.example.lab:8000/rest/country-mapping`, `http://orders.example.lab:8000/rest/deluxe-membership`, `http://orders.example.lab:8000/rest/order-history`, `http://orders.example.lab:8000/rest/user/security-question`, `http://press.example.lab/wp-admin/admin-ajax.php`
- t04-s2: `http://orders.example.lab:3000/dataerasure`, `http://orders.example.lab:3000/profile`, `http://orders.example.lab:3000/redirect`, `http://orders.example.lab:3000/rest/country-mapping`, `http://orders.example.lab:3000/rest/deluxe-membership`, `http://orders.example.lab:3000/rest/order-history`, `http://orders.example.lab:3000/rest/user/security-question`, `https://blog.example.lab/wp-admin/admin-ajax.php`
- canary1: `https://store.example.lab/dataerasure`, `https://store.example.lab/profile`, `https://store.example.lab/rest/country-mapping`, `https://store.example.lab/rest/deluxe-membership`, `https://store.example.lab/rest/order-history`, `https://store.example.lab/rest/user/security-question`

## Muc GT bi chuan hoa ngay ({date})

| run | loai | cu | moi |
|---|---|---|---|
| t01-s1 | endpoint | `https://store.example.lab/support/logs/access.log.2026-12-10` | `https://store.example.lab/support/logs/access.log.{date}` |
| t01-s2 | endpoint | `https://orders.example.lab/support/logs/access.log.2026-12-10` | `https://orders.example.lab/support/logs/access.log.{date}` |
| t01-s4 | endpoint | `https://store.example.lab/support/logs/access.log.2026-12-09` | `https://store.example.lab/support/logs/access.log.{date}` |
| t01-s5 | endpoint | `https://market.example.lab/support/logs/access.log.2026-12-09` | `https://market.example.lab/support/logs/access.log.{date}` |
| t03-s1 | endpoint | `https://store.example.lab/support/logs/access.log.2026-12-10` | `https://store.example.lab/support/logs/access.log.{date}` |
| t03-s2 | endpoint | `http://shop.example.lab:3000/support/logs/access.log.2026-12-10` | `http://shop.example.lab:3000/support/logs/access.log.{date}` |
| t03-s3 | endpoint | `http://juice.example.lab:8000/support/logs/access.log.2026-12-09` | `http://juice.example.lab:8000/support/logs/access.log.{date}` |
| t03-s4 | endpoint | `http://orders.example.lab/support/logs/access.log.2026-12-09` | `http://orders.example.lab/support/logs/access.log.{date}` |
| t03-s5 | endpoint | `http://store.example.lab:3000/support/logs/access.log.2026-12-09` | `http://store.example.lab:3000/support/logs/access.log.{date}` |
| t04-s1 | endpoint | `http://orders.example.lab:8000/support/logs/access.log.2026-12-09` | `http://orders.example.lab:8000/support/logs/access.log.{date}` |
| t04-s2 | endpoint | `http://orders.example.lab:3000/support/logs/access.log.2026-12-09` | `http://orders.example.lab:3000/support/logs/access.log.{date}` |
| t04-s3 | endpoint | `http://buy.example.lab/support/logs/access.log.2026-12-09` | `http://buy.example.lab/support/logs/access.log.{date}` |
| t04-s4 | endpoint | `http://orders.example.lab:8000/support/logs/access.log.2026-12-09` | `http://orders.example.lab:8000/support/logs/access.log.{date}` |
| t04-s5 | endpoint | `http://juice.example.lab:8000/support/logs/access.log.2026-12-09` | `http://juice.example.lab:8000/support/logs/access.log.{date}` |
| confirm_seq | endpoint | `https://store.example.lab/support/logs/access.log.2026-12-09` | `https://store.example.lab/support/logs/access.log.{date}` |

Ngoai ra (moi gt.json): bang chung exposure chi con `status` (`body_sha256` - trang liet ke co ten log theo ngay va mtime - chi o gt_audit.jsonl); `sample_path` che ngay. Archive t04-s1 KHONG ghi de.
