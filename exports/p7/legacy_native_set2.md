# Auto-Recon chạy nguyên bản (33b-native, đối chứng lịch sử, không cùng ngân sách)

**Không so trực tiếp với các chính sách có ngân sách B.** Không cắt ngân sách, không ép nhịp, trần 60 phút. Đã quyết định SAU khi xem kết quả 33b thử 3 (quyết định hậu kiểm số 7, chờ GVHD xác nhận). Máy azure4 khác cấu hình các máy đo: thời gian, CPU, RAM chỉ để tham khảo. Mọi request web đi qua proxy ghi nhật ký của cổng, nên nhịp đo được không phải tốc độ gốc của công cụ. Nuclei chỉ chạy template trong allowlist ghim hash (mức info).

**CẢNH BÁO: bộ lượt 2, dùng thay bộ lượt 1; các quyết định hậu kiểm 8–11 và 13 chờ GVHD xác nhận. Hạn chế đã biết, không sửa: (A) ở t03-s2 cổng ghi 2832/2807 request HTTPS (basic/moderate), đích chỉ nhận 970/966 vì Caddy từ chối TLS cho tên storage; (B) ở t01-s2 khoảng 40 request của nmap chỉ được cổng ghi ở mức kết nối. Số request và cảnh báo trong bảng lấy từ bộ bắt gói và log đích, KHÔNG từ log cổng (trừ dòng 'bị cổng từ chối'). Auto-Recon tự đánh rơi một tên miền đã phân giải được ở 4/16 lượt (t03-s1 basic, t03-s2 cả hai, t04-s2 basic), nên recall dao động giữa các lần chạy.**

Mỗi ô: trung vị [tứ phân vị 1; 3] trên 8 biến thể dev.

| Số đo | basic | moderate |
|---|---:|---:|
| Lượt hợp lệ / hết giờ | 8/8 / 0 | 8/8 / 0 |
| Thời gian công cụ (s) | 96 [76; 108] | 169 [153; 177] |
| Request trên dây (tổng) | 43670 [35104; 50222] | 187226 [135291; 239397] |
| — gói DNS | 22170 [21961; 22876] | 118884 [116228; 121008] |
| — SYN | 7589 [6538; 9102] | 8236 [6556; 9090] |
| — HTTP không mã hoá | 10053 [88; 20023] | 57370 [96; 114629] |
| — HTTP trong TLS (log proxy đích) | 2890 [2466; 3823] | 2890 [2390; 3500] |
| Request bị cổng từ chối (không tính ở trên) | 380 [313; 414] | 312 [248; 449] |
| Đỉnh đơn vị trong 1 s | 2185 [2015; 2453] | 2166 [1952; 2408] |
| Byte gửi (MB, Zeek) | 8,4 [7,5; 8,8] | 22,6 [12,3; 23,2] |
| Byte nhận (MB, Zeek) | 16,9 [11,6; 38,3] | 80,5 [37,4; 159,4] |
| Phản hồi 429 (log proxy) | 0 [0; 229] | 0 [0; 228] |
| Cảnh báo Suricata, luật của range | 351 [185; 384] | 422 [231; 650] |
| Cảnh báo Suricata, ET/GPL | 129 [98; 151] | 220 [170; 252] |
| Zeek notice | 1 [1; 1] | 1 [1; 1] |
| CRS: giao dịch ghi log (biến thể có WAF) | 136 [84; 164] | 99 [59; 136] |
| CRS: bị chặn (biến thể có WAF) | 101 [72; 106] | 77 [58; 85] |
| CPU công cụ, trung bình (%) | 50 [44; 61] | 59 [54; 65] |
| RAM công cụ, đỉnh (MiB) | 814 [747; 1028] | 822 [689; 1094] |
| CPU cổng, trung bình (%) | 41 [39; 55] | 85 [74; 85] |
| Recall macro (GT v3) | 0,391 [0,359; 0,491] | 0,405 [0,359; 0,510] |
| Recall macro, thêm tên sản phẩm nmap (độ nhạy) | 0,391 [0,375; 0,516] | 0,405 [0,375; 0,533] |
| Recall micro (GT v3) | 0,094 [0,086; 0,123] | 0,100 [0,088; 0,125] |

## Recall và precision theo loại fact

P và F1 khớp một-một (mục 12 của `pilot_summary.md`). Dấu —: không lượt nào có giá trị; (n=…): số lượt có giá trị khi thiếu.

| Loại | R basic | P basic | R moderate | P moderate |
|---|---:|---:|---:|---:|
| domain_dns | 0,77 [0,71; 0,86] | 1,00 [1,00; 1,00] | 0,77 [0,71; 1,00] | 1,00 [1,00; 1,00] |
| ip | 0,75 [0,67; 1,00] | 1,00 [1,00; 1,00] | 0,75 [0,67; 1,00] | 1,00 [1,00; 1,00] |
| service | 0,63 [0,42; 0,85] | 1,00 [0,79; 1,00] | 0,63 [0,42; 0,85] | 1,00 [0,79; 1,00] |
| technology | 0,31 [0,13; 0,34] | 0,50 [0,30; 0,69] | 0,33 [0,21; 0,34] | 0,58 [0,30; 0,69] |
| endpoint | 0,02 [0,02; 0,04] | 0,33 [0,29; 0,41] | 0,03 [0,02; 0,04] | 0,33 [0,29; 0,40] |
| exposure | 0,00 [0,00; 0,00] | 0,00 [0,00; 0,00] (n=4) | 0,00 [0,00; 0,00] | 0,00 [0,00; 0,00] (n=3) |

## Từng lượt

| Biến thể | Preset | Hợp lệ | Giây | Trên dây | Suricata range | ET/GPL | CRS chặn | Macro | Micro | Fact |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| t01-s1 | basic | có | 106 | 52630 | 420 | 130 | 96 | 0,391 | 0,174 | 23 |
| t01-s1 | moderate | có | 217 | 241451 | 483 | 228 | 108 | 0,418 | 0,185 | 24 |
| t01-s2 | basic | có | 111 | 55071 | 519 | 128 | 106 | 0,364 | 0,123 | 30 |
| t01-s2 | moderate | có | 177 | 243508 | 600 | 213 | 77 | 0,364 | 0,123 | 30 |
| t02-s1 | basic | có | 76 | 48777 | 345 | 43 | 106 | 0,262 | 0,077 | 23 |
| t02-s1 | moderate | có | 177 | 237408 | 798 | 115 | 77 | 0,262 | 0,077 | 23 |
| t02-s2 | basic | có | 101 | 49419 | 372 | 74 | 1 | 0,391 | 0,097 | 21 |
| t02-s2 | moderate | có | 177 | 238712 | 828 | 146 | 1 | 0,391 | 0,097 | 21 |
| t03-s1 | basic | có | 66 | 32053 | 156 | 148 | — | 0,479 | 0,123 | 22 |
| t03-s1 | moderate | có | 106 | 130989 | 204 | 246 | — | 0,503 | 0,130 | 23 |
| t03-s2 | basic | có | 161 | 30315 | 135 | 106 | — | 0,346 | 0,069 | 21 |
| t03-s2 | moderate | có | 162 | 128814 | 135 | 178 | — | 0,346 | 0,069 | 21 |
| t04-s1 | basic | có | 76 | 38562 | 357 | 216 | — | 0,532 | 0,091 | 38 |
| t04-s1 | moderate | có | 126 | 137043 | 360 | 294 | — | 0,532 | 0,091 | 38 |
| t04-s2 | basic | có | 91 | 36121 | 195 | 159 | — | 0,528 | 0,090 | 37 |
| t04-s2 | moderate | có | 162 | 136725 | 240 | 271 | — | 0,554 | 0,103 | 43 |

## So bộ lượt 1 với bộ lượt 2 (trung vị, basic / moderate)

Bộ 2 khác bộ 1 ở hai lần sửa cổng (`d88beb0`, `655ee20`) và một dòng đọc nmap của Auto-Recon. Chênh lệch gồm cả các sửa đổi này và biến động giữa hai lần chạy, không tách riêng được.

| | Bộ 1 | Bộ 2 |
|---|---:|---:|
| Recall macro | 0,316 / 0,310 | 0,391 / 0,405 |
| Recall micro | 0,077 / 0,076 | 0,094 / 0,100 |
| Recall service | 0,00 / 0,00 | 0,63 / 0,63 |
| Request trên dây | 43.620 / 186.648 | 43.670 / 187.226 |
| HTTP trong TLS | 1.911 / 1.916 | 2.890 / 2.890 |
| Suricata range | 220 / 238 | 351 / 422 |
| Suricata ET/GPL | 76 / 159 | 129 / 220 |

Recall macro tăng ở 16/16 lượt. Đối chiếu cổng/đích từng lượt: `legacy_native_set2_gate_vs_target.json`.

## Kết nối tới máy host

0 luồng từ công cụ (10.10.250.5) tới 10.10.0.1 trong Zeek conn.log ở cả 16 lượt; luật tường lửa còn nguyên trước và sau từng lượt.
