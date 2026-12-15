# Auto-Recon chạy nguyên bản (33b-native, đối chứng lịch sử, không cùng ngân sách)

**Không so trực tiếp với các chính sách có ngân sách B.** Không cắt ngân sách, không ép nhịp, trần 60 phút. Đã quyết định SAU khi xem kết quả 33b thử 3 (quyết định hậu kiểm số 7, chờ GVHD xác nhận). Máy azure4 khác cấu hình các máy đo: thời gian, CPU, RAM chỉ để tham khảo. Mọi request web đi qua proxy ghi nhật ký của cổng, nên nhịp đo được không phải tốc độ gốc của công cụ. Nuclei chỉ chạy template trong allowlist ghim hash (mức info).

**CẢNH BÁO: bộ lượt 1, CHƯA dùng làm kết quả cuối. (1) Cổng ghi nhật ký kiểm chứng chỉ phía đích và làm rớt 596–7341 request HTTPS mỗi lượt ở t01-s1, t02-s2, t04-s1, t04-s2, nên request, cảnh báo và có thể cả recall bị thấp. (2) Auto-Recon tách kết quả nmap theo ký tự xuống dòng của Windows; trên Linux nó mất toàn bộ cổng/dịch vụ, nên recall service = 0 ở cả 16 lượt.**

Mỗi ô: trung vị [tứ phân vị 1; 3] trên 8 biến thể dev.

| Số đo | basic | moderate |
|---|---:|---:|
| Lượt hợp lệ / hết giờ | 8/8 / 0 | 8/8 / 0 |
| Thời gian công cụ (s) | 86 [76; 103] | 157 [129; 179] |
| Request trên dây (tổng) | 43620 [34045; 49878] | 186648 [133460; 239201] |
| — gói DNS | 21840 [21366; 23082] | 118818 [115953; 121145] |
| — SYN | 8685 [7626; 9852] | 9378 [6943; 9869] |
| — HTTP không mã hoá | 10026 [12; 20006] | 57328 [12; 114612] |
| — HTTP trong TLS (log proxy đích) | 1911 [963; 2524] | 1916 [943; 2857] |
| Request bị cổng từ chối (không tính ở trên) | 298 [186; 402] | 295 [258; 399] |
| Đỉnh đơn vị trong 1 s | 2252 [1968; 2519] | 2172 [2116; 2698] |
| Byte gửi (MB, Zeek) | 10,0 [8,6; 11,4] | 19,3 [12,9; 24,1] |
| Byte nhận (MB, Zeek) | 19,4 [10,0; 35,6] | 46,9 [20,4; 89,7] |
| Phản hồi 429 (log proxy) | 0 [0; 227] | 0 [0; 224] |
| Cảnh báo Suricata, luật của range | 220 [99; 340] | 238 [98; 502] |
| Cảnh báo Suricata, ET/GPL | 76 [71; 109] | 159 [143; 189] |
| Zeek notice | 1 [1; 1] | 1 [1; 1] |
| CRS: giao dịch ghi log (biến thể có WAF) | 130 [84; 150] | 134 [84; 158] |
| CRS: bị chặn (biến thể có WAF) | 102 [75; 105] | 102 [75; 106] |
| CPU công cụ, trung bình (%) | 56 [48; 60] | 63 [60; 68] |
| RAM công cụ, đỉnh (MiB) | 821 [728; 1037] | 742 [620; 1133] |
| CPU cổng, trung bình (%) | 49 [42; 56] | 85 [82; 89] |
| Recall macro (GT v3) | 0,316 [0,301; 0,343] | 0,310 [0,301; 0,334] |
| Recall macro, thêm tên sản phẩm nmap (độ nhạy) | 0,316 [0,301; 0,343] | 0,310 [0,301; 0,334] |
| Recall micro (GT v3) | 0,077 [0,070; 0,090] | 0,076 [0,070; 0,087] |

## Recall và precision theo loại fact

P và F1 khớp một-một (mục 12 của `pilot_summary.md`). Dấu —: không lượt nào có giá trị; (n=…): số lượt có giá trị khi thiếu.

| Loại | R basic | P basic | R moderate | P moderate |
|---|---:|---:|---:|---:|
| domain_dns | 0,85 [0,71; 0,89] | 1,00 [1,00; 1,00] | 0,85 [0,71; 0,86] | 1,00 [1,00; 1,00] |
| ip | 0,75 [0,67; 1,00] | 1,00 [1,00; 1,00] | 0,75 [0,67; 1,00] | 1,00 [1,00; 1,00] |
| service | 0,00 [0,00; 0,00] | — | 0,00 [0,00; 0,00] | — |
| technology | 0,33 [0,26; 0,34] | 0,58 [0,35; 0,69] | 0,33 [0,26; 0,34] | 0,58 [0,35; 0,69] |
| endpoint | 0,02 [0,02; 0,04] | 0,31 [0,29; 0,42] | 0,02 [0,02; 0,04] | 0,33 [0,29; 0,42] |
| exposure | 0,00 [0,00; 0,00] | 0,00 [0,00; 0,00] (n=5) | 0,00 [0,00; 0,00] | 0,00 [0,00; 0,00] (n=4) |

## Từng lượt

| Biến thể | Preset | Hợp lệ | Giây | Trên dây | Suricata range | ET/GPL | CRS chặn | Macro | Micro | Fact |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| t01-s1 | basic | có | 101 | 52227 | 339 | 76 | 105 | 0,307 | 0,141 | 20 |
| t01-s1 | moderate | có | 187 | 241463 | 402 | 169 | 100 | 0,307 | 0,141 | 20 |
| t01-s2 | basic | có | 106 | 54632 | 318 | 108 | 100 | 0,292 | 0,100 | 25 |
| t01-s2 | moderate | có | 177 | 243803 | 375 | 197 | 105 | 0,292 | 0,100 | 25 |
| t02-s1 | basic | có | 81 | 48089 | 345 | 43 | 106 | 0,228 | 0,071 | 22 |
| t02-s1 | moderate | có | 187 | 237612 | 801 | 115 | 107 | 0,228 | 0,071 | 22 |
| t02-s2 | basic | có | 76 | 49095 | 372 | 59 | 1 | 0,324 | 0,083 | 18 |
| t02-s2 | moderate | có | 177 | 238447 | 816 | 131 | 1 | 0,324 | 0,083 | 18 |
| t03-s1 | basic | có | 71 | 32990 | 123 | 121 | — | 0,336 | 0,087 | 19 |
| t03-s1 | moderate | có | 106 | 129980 | 102 | 186 | — | 0,312 | 0,080 | 16 |
| t03-s2 | basic | có | 106 | 32919 | 99 | 77 | — | 0,304 | 0,069 | 23 |
| t03-s2 | moderate | có | 121 | 131896 | 99 | 149 | — | 0,304 | 0,069 | 23 |
| t04-s1 | basic | có | 76 | 39152 | 99 | 112 | — | 0,399 | 0,072 | 31 |
| t04-s1 | moderate | có | 131 | 135683 | 96 | 219 | — | 0,399 | 0,072 | 31 |
| t04-s2 | basic | có | 91 | 34397 | 90 | 75 | — | 0,361 | 0,067 | 28 |
| t04-s2 | moderate | có | 136 | 133981 | 87 | 147 | — | 0,361 | 0,067 | 28 |
