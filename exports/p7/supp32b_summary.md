# TASK 32b — 3 profile cường độ cố định (bổ sung sau pilot, SV duyệt 14/12 08:49)

24 run = 3 profile × 8 biến thể dev, chạy 1 lần ở B = 10000 rồi cắt theo luật Gateway (spent_trước + c_max ≤ B), như chính sách tiền tố của pilot. supp32-prep `9f651de` (thư viện 6f995179 = pilot), `--measure`. Máy: azure (t01-s2, t02-s1, t03-s1, t04-s2), azure2 (t01-s1, t03-s2), azure3 (t02-s2, t04-s1). Chấm: GT v3, bộ chấm chung. fixed_low = 5 đơn vị/s (sai lệch đã khai so với 30/phút của v1).

Thiếu: 0 · hợp lệ: fixed_low 8/8, fixed_default 8/8, fixed_aggressive 8/8

## Recall macro tại B — trung vị [IQR] qua 8 biến thể (pilot: cùng thống kê, exports/p7/pilot_summary.json)

| chính sách | B=1000 | B=2500 | B=5000 | B=10000 |
|---|---|---|---|---|
| **fixed_low** | 0,550 [0,511–0,575] | 0,567 [0,513–0,599] | 0,574 [0,513–0,615] | 0,574 [0,513–0,615] |
| **fixed_default** | 0,655 [0,574–0,688] | 0,655 [0,574–0,699] | 0,655 [0,574–0,699] | 0,655 [0,574–0,699] |
| **fixed_aggressive** | 0,115 [0,101–0,119] | 0,115 [0,101–0,119] | 0,364 [0,328–0,442] | 0,728 [0,689–0,754] |
| passive_only (pilot) | 0,115 [0,101–0,119] | 0,115 [0,101–0,119] | 0,115 [0,101–0,119] | 0,115 [0,101–0,119] |
| workflow_reproduced (pilot) | 0,115 [0,101–0,119] | 0,115 [0,101–0,119] | 0,364 [0,321–0,462] | 0,670 [0,648–0,748] |
| best_fixed_dev (pilot) | 0,350 [0,277–0,367] | 0,350 [0,306–0,367] | 0,367 [0,321–0,367] | 0,367 [0,321–0,367] |
| fixed_all (pilot) | 0,350 [0,277–0,367] | 0,350 [0,277–0,367] | 0,364 [0,328–0,437] | 0,777 [0,751–0,796] |
| greedy_static (pilot) | 0,662 [0,553–0,697] | 0,675 [0,622–0,716] | 0,686 [0,664–0,716] | 0,702 [0,683–0,718] |
| random_fill (pilot) | 0,628 [0,574–0,708] | 0,655 [0,533–0,714] | 0,632 [0,622–0,662] | 0,722 [0,650–0,748] |

## Chi phí thực tại B và mục GT xác minh duy nhất (32h) — trung vị [IQR]

| profile | spent B=1000 | B=2500 | B=5000 | B=10000 | verified B=1000 | B=10000 |
|---|---|---|---|---|---|---|
| fixed_low | 460 [456–556] | 1899 [1683–2049] | 3542 [2869–4247] | 3880 [2869–6385] | 22 [20–34] | 24 [21–35] |
| fixed_default | 458 [251–667] | 458 [251–667] | 458 [251–667] | 2864 [692–4976] | 30 [22–56] | 32 [23–56] |
| fixed_aggressive | 2 [2–2] | 2 [2–2] | 4017 [4013–4191] | 6123 [5486–6744] | 4 [4–5] | 34 [28–79] |

## Đo bổ sung (32e) — cả run, trung vị [IQR]

| profile | chi phí cả run | thời gian (s) | CPU attacker TB (%) | RAM attacker đỉnh (MiB) | CRS giao dịch audit | CRS chặn |
|---|---|---|---|---|---|---|
| fixed_low | 3880 [2869–6385] | 3114 [2066–4609] | 1,2 [1,2–1,4] | 18,2 [17,0–35,1] | 272 [208–436] | 17 [16–20] |
| fixed_default | 2864 [692–4976] | 178 [152–196] | 20,4 [18,0–27,9] | 24,4 [22,6–27,7] | 49 [6–96] | 10 [3–18] |
| fixed_aggressive | 6123 [5486–6744] | 557 [518–718] | 9,0 [7,5–15,2] | 21,2 [18,1–24,2] | 82 [6–158] | 10 [3–18] |

CRS: chỉ biến thể có WAF ModSecurity/CRS (n ghi trong json). Cảnh báo Suricata/Zeek: NA (log IDS thô ở VM).

## Từng run

| run | máy | macro cả run | chi phí | thời gian (s) | verified |
|---|---|---|---|---|---|
| t01-s1/fixed_aggressive | azure2 | 0.7453 | 6668 | 486 | 29 |
| t01-s1/fixed_default | azure2 | 0.469 | 4937 | 155 | 19 |
| t01-s1/fixed_low | azure2 | 0.469 | 2864 | 2059 | 19 |
| t01-s2/fixed_aggressive | azure | 0.71 | 5864 | 527 | 31 |
| t01-s2/fixed_default | azure | 0.6805 | 5053 | 221 | 29 |
| t01-s2/fixed_low | azure | 0.5281 | 2871 | 2068 | 22 |
| t02-s1/fixed_aggressive | azure | 0.6931 | 6971 | 1182 | 80 |
| t02-s1/fixed_default | azure | 0.6437 | 611 | 182 | 53 |
| t02-s1/fixed_low | azure | 0.5647 | 4863 | 3447 | 36 |
| t02-s2/fixed_aggressive | azure3 | 0.8943 | 8206 | 1208 | 87 |
| t02-s2/fixed_default | azure3 | 0.8476 | 655 | 188 | 68 |
| t02-s2/fixed_low | azure3 | 0.6722 | 5706 | 4102 | 35 |
| t03-s1/fixed_aggressive | azure | 0.6756 | 5386 | 564 | 27 |
| t03-s1/fixed_default | azure | 0.485 | 4962 | 1147 | 22 |
| t03-s1/fixed_low | azure | 0.4209 | 1960 | 1427 | 18 |
| t03-s2/fixed_aggressive | azure2 | 0.6717 | 6382 | 489 | 26 |
| t03-s2/fixed_default | azure2 | 0.604 | 5018 | 174 | 23 |
| t03-s2/fixed_low | azure2 | 0.6217 | 2898 | 2782 | 23 |
| t04-s1/fixed_aggressive | azure3 | 0.7561 | 5318 | 551 | 37 |
| t04-s1/fixed_default | azure3 | 0.7551 | 792 | 144 | 36 |
| t04-s1/fixed_low | azure3 | 0.5837 | 9083 | 6271 | 24 |
| t04-s2/fixed_aggressive | azure | 0.7535 | 5519 | 563 | 79 |
| t04-s2/fixed_default | azure | 0.6669 | 704 | 116 | 66 |
| t04-s2/fixed_low | azure | 0.6125 | 8422 | 6132 | 44 |
