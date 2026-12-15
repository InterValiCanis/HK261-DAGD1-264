# 32c B=5000: đối chiếu hạt giống (eps_greedy, random_fill)

**Bổ sung sau pilot, đã xem dữ liệu.** Recall theo GT v3, trung bình 8 biến thể dev; k = 0 là lượt pilot, k = 1–9 chạy thêm (TASK 38).
Khoảng tin cậy: bootstrap 10 000 lần trên 10 hạt giống (biến thể giữ cố định).

Lượt: 144/144; hợp lệ 144/144; đủ trường số đo 144/144; footprint không hợp lệ: t01-s1/eps_greedy_B5000_k7, t01-s1/eps_greedy_B5000_k8, t01-s1/eps_greedy_B5000_k9, t01-s1/random_fill_B5000_k8, t01-s1/random_fill_B5000_k9.

## Recall macro

| Phương pháp | pilot (k=0) | trung bình 10 hạt giống | SD | nhỏ nhất–lớn nhất | KTC 95 % | thứ hạng của k=0 (1 = thấp nhất) |
|---|---:|---:|---:|---|---|---:|
| eps_greedy | 0,6754 | 0,6756 | 0,0023 | 0,6710–0,6786 | 0,6742–0,6769 | 5/10 |
| random_fill | 0,6583 | 0,6616 | 0,0119 | 0,6405–0,6747 | 0,6544–0,6683 | 4/10 |

## Recall micro

| Phương pháp | pilot (k=0) | trung bình 10 hạt giống | SD | nhỏ nhất–lớn nhất | KTC 95 % | thứ hạng của k=0 (1 = thấp nhất) |
|---|---:|---:|---:|---|---|---:|
| eps_greedy | 0,2148 | 0,2163 | 0,0081 | 0,2091–0,2301 | 0,2119–0,2214 | 6/10 |
| random_fill | 0,2288 | 0,2187 | 0,0263 | 0,1840–0,2693 | 0,2039–0,2344 | 8/10 |

eps_greedy − random_fill (macro, ghép theo k): trung bình +0,0140, KTC 95 % +0,0072 đến +0,0213; dương ở 9/10 hạt giống.

## Theo biến thể (macro)

| Biến thể | Máy | eps_greedy: k0 / TB ± SD (min–max) | random_fill: k0 / TB ± SD (min–max) |
|---|---|---|---|
| t01-s1 | may-nha | 0,5900 / 0,5961 ± 0,0128 (0,5900–0,6203) | 0,6558 / 0,6566 ± 0,0441 (0,5900–0,7190) |
| t01-s2 | azure3 | 0,6805 / 0,6805 ± 0,0000 (0,6805–0,6805) | 0,6805 / 0,6455 ± 0,0658 (0,4874–0,7083) |
| t02-s1 | azure2 | 0,6230 / 0,6183 ± 0,0046 (0,6147–0,6254) | 0,6153 / 0,6028 ± 0,0585 (0,4787–0,6615) |
| t02-s2 | azure4 | 0,7850 / 0,7883 ± 0,0104 (0,7850–0,8180) | 0,8634 / 0,8124 ± 0,0400 (0,7493–0,8771) |
| t03-s1 | azure2 | 0,6756 / 0,6686 ± 0,0147 (0,6408–0,6756) | 0,6378 / 0,6270 ± 0,0369 (0,5609–0,6741) |
| t03-s2 | azure | 0,6717 / 0,6715 ± 0,0004 (0,6707–0,6717) | 0,5623 / 0,5776 ± 0,0329 (0,5290–0,6164) |
| t04-s1 | azure | 0,7115 / 0,7114 ± 0,0003 (0,7106–0,7115) | 0,6247 / 0,7213 ± 0,0414 (0,6247–0,7532) |
| t04-s2 | azure3 | 0,6663 / 0,6702 ± 0,0086 (0,6655–0,6869) | 0,6268 / 0,6498 ± 0,0417 (0,5896–0,7245) |

## Chi phí, request, cảnh báo (gộp mọi máy, trung vị 72 lượt k = 1–9)

CRS chỉ tính lượt có WAF (t01, t02). Chi phí tính mọi lượt; các cột còn lại loại 5 lượt có bước nhảy đồng hồ: t01-s1/eps_greedy_B5000_k7, t01-s1/eps_greedy_B5000_k8, t01-s1/eps_greedy_B5000_k9, t01-s1/random_fill_B5000_k8, t01-s1/random_fill_B5000_k9.

| Phương pháp | Chi phí | Request qua proxy | Gửi (MB) | Nhận (MB) | Suricata | CRS ghi / chặn | 403 | 429 | 5xx |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| eps_greedy | 4924 | 1798 | 0,62 | 16,26 | 958 | 1 / 0 | 0 | 0 | 0 |
| random_fill | 4958 | 1807 | 0,90 | 28,95 | 986 | 4 / 0 | 0 | 0 | 0 |

## Thời gian, CPU, RAM theo loại máy (trung vị)

Mỗi loại máy chạy các biến thể khác nhau, nên chênh lệch giữa các hàng gồm cả khác biệt biến thể, không phải chỉ do máy.

| Phương pháp | Loại máy | Biến thể | Lượt | Thời gian (s) | CPU TB công cụ (%) | RAM đỉnh công cụ (MiB) |
|---|---|---|---:|---:|---:|---:|
| eps_greedy | Intel 8272CL (VM) | t01-s2, t02-s1, t03-s1, t03-s2, t04-s1, t04-s2 | 54 | 287 | 23,9 | 19 |
| eps_greedy | AMD EPYC 7763 (VM) | t02-s2 | 9 | 304 | 16,6 | 18 |
| eps_greedy | Intel i5-11320H (máy nhà) | t01-s1 | 6 | 255 | 9,8 | 18 |
| random_fill | Intel 8272CL (VM) | t01-s2, t02-s1, t03-s1, t03-s2, t04-s1, t04-s2 | 54 | 557 | 13,6 | 20 |
| random_fill | AMD EPYC 7763 (VM) | t02-s2 | 9 | 359 | 16,9 | 18 |
| random_fill | Intel i5-11320H (máy nhà) | t01-s1 | 7 | 478 | 5,7 | 16 |

## Từng lượt

| Lượt | Máy | Macro | Micro | Chi phí | Thời gian (s) | CPU (%) | RAM (MiB) | Hợp lệ |
|---|---|---:|---:|---:|---:|---:|---:|---|
| t01-s1/eps_greedy_B5000_k1 | may-nha | 0,5900 | 0,2500 | 4825 | 243 | 8,9 | 26 | có |
| t01-s1/eps_greedy_B5000_k2 | may-nha | 0,5900 | 0,2500 | 4789 | 243 | 10,4 | 18 | có |
| t01-s1/eps_greedy_B5000_k3 | may-nha | 0,5900 | 0,2500 | 4790 | 256 | 9,2 | 17 | có |
| t01-s1/eps_greedy_B5000_k4 | may-nha | 0,5900 | 0,2500 | 4825 | 259 | 11,2 | 18 | có |
| t01-s1/eps_greedy_B5000_k5 | may-nha | 0,6203 | 0,2717 | 4856 | 268 | 8,6 | 17 | có |
| t01-s1/eps_greedy_B5000_k6 | may-nha | 0,5900 | 0,2500 | 4825 | 254 | 11,4 | 18 | có |
| t01-s1/eps_greedy_B5000_k7 | may-nha | 0,5900 | 0,2500 | 4825 | 253 | 10,6 | 18 | chỉ recall, chi phí |
| t01-s1/eps_greedy_B5000_k8 | may-nha | 0,5900 | 0,2500 | 4829 | 261 | 6,7 | 14 | chỉ recall, chi phí |
| t01-s1/eps_greedy_B5000_k9 | may-nha | 0,6203 | 0,2717 | 4826 | 266 | 9,0 | 18 | chỉ recall, chi phí |
| t01-s1/random_fill_B5000_k1 | may-nha | 0,6558 | 0,2391 | 4861 | 507 | 3,1 | 16 | có |
| t01-s1/random_fill_B5000_k2 | may-nha | 0,5900 | 0,2500 | 4852 | 230 | 8,1 | 18 | có |
| t01-s1/random_fill_B5000_k3 | may-nha | 0,6861 | 0,2609 | 4974 | 478 | 2,6 | 16 | có |
| t01-s1/random_fill_B5000_k4 | may-nha | 0,6887 | 0,2717 | 4914 | 565 | 5,7 | 17 | có |
| t01-s1/random_fill_B5000_k5 | may-nha | 0,6203 | 0,2717 | 4819 | 250 | 9,7 | 16 | có |
| t01-s1/random_fill_B5000_k6 | may-nha | 0,6178 | 0,2609 | 4859 | 313 | 11,8 | 19 | có |
| t01-s1/random_fill_B5000_k7 | may-nha | 0,7190 | 0,2935 | 4849 | 528 | 3,7 | 16 | có |
| t01-s1/random_fill_B5000_k8 | may-nha | 0,7125 | 0,2826 | 4962 | 544 | 2,8 | 14 | chỉ recall, chi phí |
| t01-s1/random_fill_B5000_k9 | may-nha | 0,6203 | 0,2717 | 4870 | 258 | 11,5 | 25 | chỉ recall, chi phí |
| t01-s2/eps_greedy_B5000_k1 | azure3 | 0,6805 | 0,2231 | 4953 | 291 | 29,8 | 26 | có |
| t01-s2/eps_greedy_B5000_k2 | azure3 | 0,6805 | 0,2231 | 4922 | 291 | 26,8 | 21 | có |
| t01-s2/eps_greedy_B5000_k3 | azure3 | 0,6805 | 0,2231 | 4919 | 288 | 28,1 | 17 | có |
| t01-s2/eps_greedy_B5000_k4 | azure3 | 0,6805 | 0,2231 | 4919 | 287 | 27,6 | 19 | có |
| t01-s2/eps_greedy_B5000_k5 | azure3 | 0,6805 | 0,2231 | 4920 | 289 | 28,6 | 19 | có |
| t01-s2/eps_greedy_B5000_k6 | azure3 | 0,6805 | 0,2231 | 4881 | 285 | 27,3 | 18 | có |
| t01-s2/eps_greedy_B5000_k7 | azure3 | 0,6805 | 0,2231 | 4882 | 286 | 28,8 | 21 | có |
| t01-s2/eps_greedy_B5000_k8 | azure3 | 0,6805 | 0,2231 | 4880 | 285 | 31,1 | 19 | có |
| t01-s2/eps_greedy_B5000_k9 | azure3 | 0,6805 | 0,2231 | 4881 | 285 | 27,1 | 19 | có |
| t01-s2/random_fill_B5000_k1 | azure3 | 0,6184 | 0,1769 | 4883 | 466 | 10,7 | 16 | có |
| t01-s2/random_fill_B5000_k2 | azure3 | 0,4874 | 0,1462 | 4889 | 241 | 19,7 | 17 | có |
| t01-s2/random_fill_B5000_k3 | azure3 | 0,6789 | 0,2154 | 4966 | 268 | 25,4 | 23 | có |
| t01-s2/random_fill_B5000_k4 | azure3 | 0,6805 | 0,2231 | 4967 | 504 | 11,9 | 19 | có |
| t01-s2/random_fill_B5000_k5 | azure3 | 0,6805 | 0,2231 | 4950 | 561 | 15,4 | 21 | có |
| t01-s2/random_fill_B5000_k6 | azure3 | 0,7083 | 0,2308 | 4960 | 578 | 13,2 | 20 | có |
| t01-s2/random_fill_B5000_k7 | azure3 | 0,6511 | 0,2077 | 4950 | 551 | 14,5 | 18 | có |
| t01-s2/random_fill_B5000_k8 | azure3 | 0,6805 | 0,2231 | 4966 | 283 | 26,8 | 25 | có |
| t01-s2/random_fill_B5000_k9 | azure3 | 0,5890 | 0,1615 | 4884 | 466 | 8,7 | 16 | có |
| t02-s1/eps_greedy_B5000_k1 | azure2 | 0,6147 | 0,3018 | 4923 | 248 | 17,5 | 17 | có |
| t02-s1/eps_greedy_B5000_k2 | azure2 | 0,6147 | 0,3018 | 4923 | 248 | 20,3 | 17 | có |
| t02-s1/eps_greedy_B5000_k3 | azure2 | 0,6147 | 0,3018 | 4931 | 259 | 16,9 | 17 | có |
| t02-s1/eps_greedy_B5000_k4 | azure2 | 0,6147 | 0,3018 | 4923 | 248 | 18,4 | 16 | có |
| t02-s1/eps_greedy_B5000_k5 | azure2 | 0,6254 | 0,3550 | 4965 | 282 | 16,3 | 17 | có |
| t02-s1/eps_greedy_B5000_k6 | azure2 | 0,6147 | 0,3018 | 4947 | 282 | 18,6 | 17 | có |
| t02-s1/eps_greedy_B5000_k7 | azure2 | 0,6230 | 0,3432 | 4965 | 281 | 15,3 | 16 | có |
| t02-s1/eps_greedy_B5000_k8 | azure2 | 0,6230 | 0,3432 | 4965 | 280 | 15,8 | 16 | có |
| t02-s1/eps_greedy_B5000_k9 | azure2 | 0,6147 | 0,3018 | 4915 | 237 | 18,5 | 19 | có |
| t02-s1/random_fill_B5000_k1 | azure2 | 0,5921 | 0,1893 | 4867 | 404 | 15,6 | 16 | có |
| t02-s1/random_fill_B5000_k2 | azure2 | 0,5258 | 0,1183 | 4980 | 779 | 4,6 | 20 | có |
| t02-s1/random_fill_B5000_k3 | azure2 | 0,6094 | 0,1893 | 4966 | 1414 | 3,5 | 17 | có |
| t02-s1/random_fill_B5000_k4 | azure2 | 0,6615 | 0,4024 | 4926 | 699 | 9,8 | 28 | có |
| t02-s1/random_fill_B5000_k5 | azure2 | 0,6153 | 0,2189 | 4938 | 896 | 6,6 | 18 | có |
| t02-s1/random_fill_B5000_k6 | azure2 | 0,6520 | 0,3550 | 4957 | 837 | 7,0 | 28 | có |
| t02-s1/random_fill_B5000_k7 | azure2 | 0,6234 | 0,2130 | 4968 | 644 | 7,8 | 17 | có |
| t02-s1/random_fill_B5000_k8 | azure2 | 0,4787 | 0,1302 | 4988 | 754 | 2,9 | 17 | có |
| t02-s1/random_fill_B5000_k9 | azure2 | 0,6544 | 0,3669 | 4941 | 346 | 16,6 | 29 | có |
| t02-s2/eps_greedy_B5000_k1 | azure4 | 0,7850 | 0,2759 | 4940 | 304 | 15,6 | 18 | có |
| t02-s2/eps_greedy_B5000_k2 | azure4 | 0,7850 | 0,2759 | 4923 | 306 | 16,9 | 18 | có |
| t02-s2/eps_greedy_B5000_k3 | azure4 | 0,8180 | 0,4345 | 4974 | 227 | 18,5 | 17 | có |
| t02-s2/eps_greedy_B5000_k4 | azure4 | 0,7850 | 0,2759 | 4927 | 293 | 18,9 | 18 | có |
| t02-s2/eps_greedy_B5000_k5 | azure4 | 0,7850 | 0,2759 | 4939 | 303 | 17,6 | 18 | có |
| t02-s2/eps_greedy_B5000_k6 | azure4 | 0,7850 | 0,2759 | 4939 | 303 | 16,5 | 18 | có |
| t02-s2/eps_greedy_B5000_k7 | azure4 | 0,7850 | 0,2759 | 4945 | 304 | 16,5 | 18 | có |
| t02-s2/eps_greedy_B5000_k8 | azure4 | 0,7850 | 0,2759 | 4939 | 304 | 16,6 | 18 | có |
| t02-s2/eps_greedy_B5000_k9 | azure4 | 0,7850 | 0,2759 | 4940 | 306 | 16,6 | 18 | có |
| t02-s2/random_fill_B5000_k1 | azure4 | 0,8771 | 0,5172 | 4969 | 840 | 5,3 | 23 | có |
| t02-s2/random_fill_B5000_k2 | azure4 | 0,8476 | 0,4690 | 4976 | 213 | 17,2 | 20 | có |
| t02-s2/random_fill_B5000_k3 | azure4 | 0,8159 | 0,3310 | 4965 | 299 | 15,6 | 17 | có |
| t02-s2/random_fill_B5000_k4 | azure4 | 0,8180 | 0,4345 | 4931 | 343 | 16,9 | 18 | có |
| t02-s2/random_fill_B5000_k5 | azure4 | 0,7493 | 0,5172 | 4929 | 404 | 18,9 | 33 | có |
| t02-s2/random_fill_B5000_k6 | azure4 | 0,7893 | 0,2966 | 4965 | 848 | 5,8 | 18 | có |
| t02-s2/random_fill_B5000_k7 | azure4 | 0,7850 | 0,2759 | 4966 | 256 | 18,3 | 17 | có |
| t02-s2/random_fill_B5000_k8 | azure4 | 0,7893 | 0,2966 | 4964 | 359 | 18,7 | 18 | có |
| t02-s2/random_fill_B5000_k9 | azure4 | 0,7893 | 0,2966 | 4964 | 409 | 14,1 | 18 | có |
| t03-s1/eps_greedy_B5000_k1 | azure2 | 0,6756 | 0,1957 | 4927 | 310 | 23,2 | 20 | có |
| t03-s1/eps_greedy_B5000_k2 | azure2 | 0,6756 | 0,1957 | 4869 | 308 | 28,0 | 21 | có |
| t03-s1/eps_greedy_B5000_k3 | azure2 | 0,6756 | 0,1957 | 4905 | 370 | 19,9 | 20 | có |
| t03-s1/eps_greedy_B5000_k4 | azure2 | 0,6756 | 0,1957 | 4913 | 316 | 26,3 | 19 | có |
| t03-s1/eps_greedy_B5000_k5 | azure2 | 0,6408 | 0,1812 | 4920 | 367 | 20,3 | 20 | có |
| t03-s1/eps_greedy_B5000_k6 | azure2 | 0,6756 | 0,1957 | 4927 | 308 | 23,1 | 24 | có |
| t03-s1/eps_greedy_B5000_k7 | azure2 | 0,6756 | 0,1957 | 4909 | 308 | 24,6 | 21 | có |
| t03-s1/eps_greedy_B5000_k8 | azure2 | 0,6408 | 0,1812 | 4926 | 309 | 27,1 | 21 | có |
| t03-s1/eps_greedy_B5000_k9 | azure2 | 0,6756 | 0,1957 | 4909 | 309 | 24,8 | 26 | có |
| t03-s1/random_fill_B5000_k1 | azure2 | 0,6393 | 0,1739 | 4950 | 569 | 12,8 | 20 | có |
| t03-s1/random_fill_B5000_k2 | azure2 | 0,6280 | 0,1812 | 4876 | 642 | 10,2 | 20 | có |
| t03-s1/random_fill_B5000_k3 | azure2 | 0,5609 | 0,1377 | 4820 | 506 | 9,9 | 18 | có |
| t03-s1/random_fill_B5000_k4 | azure2 | 0,6473 | 0,2754 | 4888 | 673 | 10,1 | 19 | có |
| t03-s1/random_fill_B5000_k5 | azure2 | 0,6378 | 0,1667 | 4888 | 278 | 26,3 | 19 | có |
| t03-s1/random_fill_B5000_k6 | azure2 | 0,6741 | 0,1884 | 4895 | 340 | 25,0 | 25 | có |
| t03-s1/random_fill_B5000_k7 | azure2 | 0,6458 | 0,2681 | 4971 | 517 | 11,3 | 17 | có |
| t03-s1/random_fill_B5000_k8 | azure2 | 0,5609 | 0,1377 | 4845 | 593 | 8,4 | 18 | có |
| t03-s1/random_fill_B5000_k9 | azure2 | 0,6378 | 0,1667 | 4933 | 242 | 25,4 | 19 | có |
| t03-s2/eps_greedy_B5000_k1 | azure | 0,6717 | 0,1376 | 4901 | 370 | 22,2 | 30 | có |
| t03-s2/eps_greedy_B5000_k2 | azure | 0,6707 | 0,1323 | 4881 | 386 | 18,4 | 20 | có |
| t03-s2/eps_greedy_B5000_k3 | azure | 0,6707 | 0,1323 | 4855 | 334 | 23,3 | 20 | có |
| t03-s2/eps_greedy_B5000_k4 | azure | 0,6717 | 0,1376 | 4893 | 338 | 21,3 | 21 | có |
| t03-s2/eps_greedy_B5000_k5 | azure | 0,6717 | 0,1376 | 4916 | 367 | 19,5 | 20 | có |
| t03-s2/eps_greedy_B5000_k6 | azure | 0,6717 | 0,1376 | 4882 | 357 | 20,4 | 20 | có |
| t03-s2/eps_greedy_B5000_k7 | azure | 0,6717 | 0,1376 | 4925 | 371 | 20,8 | 23 | có |
| t03-s2/eps_greedy_B5000_k8 | azure | 0,6717 | 0,1376 | 4873 | 337 | 21,8 | 22 | có |
| t03-s2/eps_greedy_B5000_k9 | azure | 0,6717 | 0,1376 | 4893 | 343 | 24,3 | 21 | có |
| t03-s2/random_fill_B5000_k1 | azure | 0,6040 | 0,1217 | 4932 | 242 | 19,6 | 18 | có |
| t03-s2/random_fill_B5000_k2 | azure | 0,6040 | 0,1217 | 4848 | 1160 | 6,3 | 22 | có |
| t03-s2/random_fill_B5000_k3 | azure | 0,5613 | 0,1111 | 4883 | 477 | 12,5 | 22 | có |
| t03-s2/random_fill_B5000_k4 | azure | 0,5290 | 0,1111 | 4722 | 498 | 10,7 | 19 | có |
| t03-s2/random_fill_B5000_k5 | azure | 0,6040 | 0,1217 | 4896 | 230 | 25,4 | 19 | có |
| t03-s2/random_fill_B5000_k6 | azure | 0,5623 | 0,1164 | 4841 | 705 | 7,4 | 20 | có |
| t03-s2/random_fill_B5000_k7 | azure | 0,6164 | 0,1376 | 4753 | 661 | 8,7 | 24 | có |
| t03-s2/random_fill_B5000_k8 | azure | 0,6040 | 0,1217 | 4921 | 570 | 10,3 | 20 | có |
| t03-s2/random_fill_B5000_k9 | azure | 0,5290 | 0,1111 | 4859 | 616 | 9,8 | 18 | có |
| t04-s1/eps_greedy_B5000_k1 | azure | 0,7115 | 0,1538 | 4955 | 302 | 27,9 | 20 | có |
| t04-s1/eps_greedy_B5000_k2 | azure | 0,7106 | 0,1490 | 4957 | 286 | 28,6 | 18 | có |
| t04-s1/eps_greedy_B5000_k3 | azure | 0,7115 | 0,1538 | 4982 | 278 | 22,6 | 21 | có |
| t04-s1/eps_greedy_B5000_k4 | azure | 0,7115 | 0,1538 | 4964 | 303 | 27,7 | 17 | có |
| t04-s1/eps_greedy_B5000_k5 | azure | 0,7115 | 0,1538 | 4965 | 283 | 24,4 | 19 | có |
| t04-s1/eps_greedy_B5000_k6 | azure | 0,7115 | 0,1538 | 4961 | 302 | 25,9 | 17 | có |
| t04-s1/eps_greedy_B5000_k7 | azure | 0,7115 | 0,1538 | 4961 | 304 | 27,1 | 18 | có |
| t04-s1/eps_greedy_B5000_k8 | azure | 0,7115 | 0,1538 | 4966 | 284 | 24,7 | 17 | có |
| t04-s1/eps_greedy_B5000_k9 | azure | 0,7115 | 0,1538 | 4961 | 307 | 28,0 | 18 | có |
| t04-s1/random_fill_B5000_k1 | azure | 0,7077 | 0,1538 | 4976 | 657 | 18,8 | 26 | có |
| t04-s1/random_fill_B5000_k2 | azure | 0,7523 | 0,1587 | 4969 | 616 | 18,5 | 19 | có |
| t04-s1/random_fill_B5000_k3 | azure | 0,6930 | 0,1394 | 4967 | 523 | 12,7 | 21 | có |
| t04-s1/random_fill_B5000_k4 | azure | 0,7067 | 0,1490 | 4979 | 586 | 14,5 | 20 | có |
| t04-s1/random_fill_B5000_k5 | azure | 0,7186 | 0,1490 | 4977 | 291 | 23,3 | 20 | có |
| t04-s1/random_fill_B5000_k6 | azure | 0,7523 | 0,1587 | 4975 | 598 | 18,0 | 21 | có |
| t04-s1/random_fill_B5000_k7 | azure | 0,7513 | 0,1538 | 4968 | 552 | 15,6 | 19 | có |
| t04-s1/random_fill_B5000_k8 | azure | 0,7532 | 0,1635 | 4977 | 656 | 16,1 | 33 | có |
| t04-s1/random_fill_B5000_k9 | azure | 0,7532 | 0,1635 | 4967 | 607 | 18,7 | 23 | có |
| t04-s2/eps_greedy_B5000_k1 | azure3 | 0,6655 | 0,1345 | 4965 | 261 | 21,7 | 18 | có |
| t04-s2/eps_greedy_B5000_k2 | azure3 | 0,6869 | 0,2466 | 4981 | 265 | 23,8 | 18 | có |
| t04-s2/eps_greedy_B5000_k3 | azure3 | 0,6680 | 0,1480 | 4979 | 271 | 23,7 | 18 | có |
| t04-s2/eps_greedy_B5000_k4 | azure3 | 0,6663 | 0,1390 | 4971 | 270 | 24,4 | 21 | có |
| t04-s2/eps_greedy_B5000_k5 | azure3 | 0,6861 | 0,2422 | 4967 | 263 | 25,2 | 18 | có |
| t04-s2/eps_greedy_B5000_k6 | azure3 | 0,6655 | 0,1345 | 4965 | 272 | 27,6 | 18 | có |
| t04-s2/eps_greedy_B5000_k7 | azure3 | 0,6663 | 0,1390 | 4977 | 265 | 22,4 | 18 | có |
| t04-s2/eps_greedy_B5000_k8 | azure3 | 0,6655 | 0,1345 | 4967 | 262 | 22,6 | 18 | có |
| t04-s2/eps_greedy_B5000_k9 | azure3 | 0,6655 | 0,1345 | 4967 | 263 | 24,0 | 18 | có |
| t04-s2/random_fill_B5000_k1 | azure3 | 0,6204 | 0,1076 | 4965 | 230 | 20,4 | 18 | có |
| t04-s2/random_fill_B5000_k2 | azure3 | 0,6893 | 0,1390 | 4966 | 268 | 24,6 | 42 | có |
| t04-s2/random_fill_B5000_k3 | azure3 | 0,6706 | 0,1300 | 4973 | 307 | 24,2 | 31 | có |
| t04-s2/random_fill_B5000_k4 | azure3 | 0,6622 | 0,2870 | 4972 | 566 | 10,8 | 36 | có |
| t04-s2/random_fill_B5000_k5 | azure3 | 0,7245 | 0,3229 | 4975 | 278 | 24,1 | 24 | có |
| t04-s2/random_fill_B5000_k6 | azure3 | 0,6412 | 0,1121 | 4963 | 286 | 24,1 | 36 | có |
| t04-s2/random_fill_B5000_k7 | azure3 | 0,6012 | 0,1928 | 4962 | 614 | 14,3 | 44 | có |
| t04-s2/random_fill_B5000_k8 | azure3 | 0,5896 | 0,1166 | 4963 | 618 | 14,1 | 45 | có |
| t04-s2/random_fill_B5000_k9 | azure3 | 0,6721 | 0,2735 | 4965 | 466 | 9,0 | 21 | có |
