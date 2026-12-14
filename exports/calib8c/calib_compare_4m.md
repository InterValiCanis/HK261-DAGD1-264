# Hieu chuan nhieu may - goi calib (tham chieu: azure)

KET QUA: DAT — dat tuyet doi NGOAI nguon da khai (phia muc tieu, exempt_calib): CO; tuyet doi ca nguon da khai: KHONG

## Lech thuoc nguon da khai (mien, SV 12/12 02:44)

| may | so request lech | fact lech | theo action |
|---|---|---|---|
| azure2 | 8 | 4 | {'crawl_deep': -4, 'dirlist_expand': -4} |

| may | ket qua | commit | config | gt_stable_on_machine | gt_equal | ceiling_ok | facts_equal | cost_equal | worker_rate | drops_zero | chi phi thuc | fact | max worker 1 s | goi rot | trang bi cat oracle (run1, run2) | trang bi cat attacker | nguon bat dinh |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| azure | DAT | ok | ok | ok | ok | ok | ok | ok | ok | ok | 73987 | 8408 | 41 | 0 | [4, 4] | 2 | - |
| azure3 | DAT | ok | ok | ok | ok | ok | ok | ok | ok | ok | 73987 | 8408 | 41 | 0 | [4, 4] | 2 | - |
| azure2 | DAT | ok | ok | ok | ok | ok | **LECH** | **LECH** | ok | ok | 73979 | 8404 | 41 | 0 | [4, 4] | 2 | lech thuoc nguon bat dinh da khai: crawl_deep -4 (juice_truncated_listing); dirlist_expand -4 (juice_truncated_listing) |
| may-nha | DAT | ok | ok | ok | ok | ok | ok | ok | ok | ok | 73987 | 8408 | 41 | 0 | [4, 4] | 2 | - |

Nhan 'lech thuoc nguon bat dinh da khai': moi fact/chi phi lech deu thuoc exports/p4/diag/nondeterministic_sources.md (TASK 10); KET QUA van la LECH (tieu chi khong doi).
Trang liet ke bi cat (Content-Length lech cua Juice Shop): bao rieng, KHONG tinh la lech. Oracle lay lai tu backend (audit listing_source); attacker chi co front (lib_result.listing_truncated).
