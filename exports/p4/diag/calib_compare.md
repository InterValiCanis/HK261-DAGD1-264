# Hieu chuan nhieu may - goi calib (tham chieu: may-nha)

KET QUA: LECH

| may | ket qua | commit | config | gt_stable_on_machine | gt_equal | ceiling_ok | facts_equal | cost_equal | worker_rate | drops_zero | chi phi thuc | fact | max worker 1 s | goi rot | trang bi cat oracle (run1, run2) | trang bi cat attacker | nguon bat dinh |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| may-nha | DAT | ok | ok | ok | ok | ok | ok | ok | ok | ok | 73980 | 8408 | 41 | 0 | [4, 4] | 2 | - |
| azure | DAT | ok | ok | ok | ok | ok | ok | ok | ok | ok | 73980 | 8408 | 41 | 0 | [4, 4] | 2 | - |
| oracle | LECH | ok | ok | ok | ok | ok | ok | **LECH** | ok | ok | 73976 | 8408 | 41 | 0 | [4, 4] | 2 | NGOAI danh sach: chi phi ngoai danh sach: ip_sweep -8 |

## oracle: chi tiet lech

```
{
 "checks": {
  "commit": true,
  "config": true,
  "gt_stable_on_machine": true,
  "gt_equal": true,
  "ceiling_ok": true,
  "facts_equal": true,
  "cost_equal": false,
  "worker_rate": true,
  "drops_zero": true
 },
 "facts_extra": [],
 "facts_missing": [],
 "gt_diff": {
  "only_ref": [],
  "only_this": [],
  "counts_equal": true
 },
 "cost_diff_by_action": {
  "crawl_deep": 4,
  "ip_sweep": -8
 },
 "nondet_ok": false,
 "nondet_why": "chi phi ngoai danh sach: ip_sweep -8"
}
```

Nhan 'lech thuoc nguon bat dinh da khai': moi fact/chi phi lech deu thuoc exports/p4/diag/nondeterministic_sources.md (TASK 10); KET QUA van la LECH (tieu chi khong doi).
Trang liet ke bi cat (Content-Length lech cua Juice Shop): bao rieng, KHONG tinh la lech. Oracle lay lai tu backend (audit listing_source); attacker chi co front (lib_result.listing_truncated).
