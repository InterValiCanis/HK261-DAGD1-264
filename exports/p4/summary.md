## 20 bien the

| bien the | app | host/vhost | cong khong chuan | host TLS | RAM MiB | boot s | GT chinh (dom/ip/svc/tech/ep/exp) | GT relaxed ep | waf_protected | do phu oracle |
|---|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | juice, minio, grafana, nginx | 6 | 3000,9000,9001 | 1 | 528 | 11.2 | 7/4/6/6/117/16 | 124 (+7) | 5 | 117/117 |
| t01-s2 | juice, minio, prometheus, nginx | 6 | 8080,8443,9000,9001 | 4 | 425 | 8.5 | 7/3/7/6/132/18 | 141 (+9) | 5 | 132/132 |
| t01-s3 | juice, minio, prometheus, nginx | 6 | 9000,9001 | 3 | 1048 | 9.5 | 7/3/5/6/120/15 | 129 (+9) | 5 | 120/120 |
| t01-s4 | juice, minio, grafana, nginx | 6 | 8080,8443 | 6 | 1101 | 22.1 | 7/2/5/6/127/19 | 134 (+7) | 5 | 127/127 |
| t01-s5 | juice, minio, prometheus, nginx | 6 | 8080,9090 | 5 | 978 | 8.7 | 7/3/5/6/132/18 | 141 (+9) | 5 | 132/132 |
| t02-s1 | wordpress, ghost, phpmyadmin, nginx | 5 | 8080,8081 | 3 | 980 | 52.0 | 6/3/5/6/82/19 | 83 (+1) | 0 | 82/82 |
| t02-s2 | wordpress, ghost, adminer, nginx | 5 | 8080,8443 | 3 | 861 | 47.8 | 6/3/5/7/63/13 | 64 (+1) | 0 | 63/63 |
| t02-s3 | wordpress, ghost, phpmyadmin, nginx | 5 | 2368,8888 | 2 | 1629 | 75.5 | 6/4/5/6/82/14 | 83 (+1) | 0 | 82/82 |
| t02-s4 | wordpress, ghost, adminer, nginx | 5 | 2368,8080 | 3 | 1515 | 46.8 | 6/4/5/7/63/12 | 64 (+1) | 0 | 63/63 |
| t02-s5 | wordpress, ghost, phpmyadmin, nginx | 5 | 8080,8443 | 4 | 1504 | 47.8 | 6/3/5/6/82/14 | 83 (+1) | 0 | 82/82 |
| t03-s1 | prometheus, minio, juice, grafana | 5 | 8080,9000,9001 | 2 | 510 | 10.8 | 7/3/6/5/153/19 | 163 (+10) | 0 | 153/153 |
| t03-s2 | grafana, minio, juice, prometheus | 5 | 3000,9090 | 1 | 525 | 10.5 | 7/4/5/5/154/19 | 164 (+10) | 0 | 154/154 |
| t03-s3 | prometheus, minio, juice, grafana | 5 | 8000,9000,9001 | 1 | 1107 | 19.4 | 7/4/6/5/142/16 | 152 (+10) | 12 | 142/142 |
| t03-s4 | prometheus, minio, juice, grafana | 5 | 3000,8080 | 1 | 1070 | 25.0 | 7/3/5/5/154/19 | 164 (+10) | 0 | 154/154 |
| t03-s5 | grafana, minio, juice, prometheus | 5 | 3000,9000,9001,9090 | 1 | 1081 | 23.5 | 7/5/7/5/153/19 | 163 (+10) | 0 | 153/153 |
| t04-s1 | wordpress, grafana, juice, prometheus, adminer | 5 | 8000,8443 | 3 | 1208 | 36.6 | 7/2/5/8/172/30 | 182 (+10) | 0 | 172/172 |
| t04-s2 | wordpress, grafana, juice, prometheus, phpmyadmin | 5 | 3000,8081 | 3 | 589 | 14.2 | 7/2/5/7/208/29 | 218 (+10) | 0 | 208/208 |
| t04-s3 | wordpress, grafana, juice, prometheus, phpmyadmin | 5 | 8080,8081 | 2 | 1177 | 21.5 | 7/2/5/7/208/35 | 218 (+10) | 0 | 208/208 |
| t04-s4 | wordpress, prometheus, juice, grafana, adminer | 5 | 8000,8443,9090 | 3 | 1162 | 17.8 | 7/2/6/8/189/24 | 199 (+10) | 0 | 189/189 |
| t04-s5 | wordpress, prometheus, juice, grafana, phpmyadmin | 5 | 8000,8080 | 2 | 1170 | 20.4 | 7/2/5/7/209/35 | 219 (+10) | 0 | 209/209 |

## Jaccard trung binh giua cac seed (tuple app, cong, scheme, sau_proxy)

- t01: 0.648 (min 0.333, max 0.875)
- t02: 0.724 (min 0.667, max 0.857)
- t03: 0.832 (min 0.5, max 1.0)
- t04: 0.784 (min 0.571, max 0.889)

## EV5 + uoc tinh P7 (R = 40 don vi/s)

- min C_lib = 52984; B_max <= C_lib/5 -> luoi B = [1000, 2500, 5000, 10000]
- t01-s1: boot+on dinh+don 74.2 s (Suricata +30 s); run theo B: {1000: 78.1, 2500: 78.1, 5000: 183.6, 10000: 247.9}
- t01-s2: boot+on dinh+don 70.9 s (Suricata +30 s); run theo B: {1000: 74.8, 2500: 74.8, 5000: 180.4, 10000: 266.9}
- t02-s1: boot+on dinh+don 115.7 s (Suricata +30 s); run theo B: {1000: 122.4, 2500: 122.4, 5000: 226.3, 10000: 974.0}
- t02-s2: boot+on dinh+don 111.7 s (Suricata +30 s); run theo B: {1000: 118.3, 2500: 118.3, 5000: 223.5, 10000: 1004.7}
- t03-s1: boot+on dinh+don 72.7 s (Suricata +30 s); run theo B: {1000: 76.6, 2500: 76.6, 5000: 182.1, 10000: 274.7}
- t03-s2: boot+on dinh+don 72.5 s (Suricata +30 s); run theo B: {1000: 76.4, 2500: 76.4, 5000: 183.0, 10000: 275.9}
- t04-s1: boot+on dinh+don 76.6 s (Suricata +0 s); run theo B: {1000: 81.3, 2500: 81.3, 5000: 250.9, 10000: 302.5}
- t04-s2: boot+on dinh+don 77.3 s (Suricata +30 s); run theo B: {1000: 81.2, 2500: 81.2, 5000: 242.6, 10000: 286.6}
- 1 run trung binh theo B (s): {1000: 88.6, 2500: 88.6, 5000: 209.0, 10000: 454.1}; can duoi chinh sach B/R: {1000: 25.0, 2500: 62.5, 5000: 125.0, 10000: 250.0}
- chien dich: 20 bien the x 2 lan lap x (4 chinh sach co dinh x 1 o B_max + 8 chinh sach doc ngan sach x 4 muc B) = 1440 run (moi run da gom ~30 s khoi dong Suricata neu run do khong co); TONG ~94.9 gio may (khoang 62.4-178.0 gio theo bien the nho/lon)

## Tran thu vien 8 bien the (R = 40) va nhan muc truot

Nguong kiem toc do THUC (max cua so truot 1 s, phia mang, sniffer dau thoi gian kernel): action worker <= R+1 = 41 (bucket 1 token); action Nuclei (nuclei_tech, nuclei_exposure_info) <= 2R+1 = 81 - NGOAI LE DA KHAI BAO: -rl cua Nuclei la cua so co dinh, dinh tuc thoi toi 2R.

| bien the | mode | macro chinh | macro relaxed | domain_dns | ip | service | technology | endpoint | exposure | nhan truot (M1/M2/M3/khac) | C_lib | wall thu vien s | worker max/s | Nuclei max/s | rate_verified | restart |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | ceiling | 0.6716 | 0.6659 | 5/7 | 3/4 | 4/6 | 4/6 | 71/117 | 10/16 | 2/43/13/1 | 52984 | 1799.2 | 40 | 80 | True | 0 |
| t01-s2 | ceiling | 0.7582 | 0.7532 | 6/7 | 3/3 | 7/7 | 5/6 | 62/132 | 7/18 | 26/33/22/2 | 60927 | 2789.4 | 40 | 80 | True | 0 |
| t02-s1 | ceiling | 0.6189 | 0.6181 | 5/6 | 2/3 | 4/5 | 4/6 | 31/82 | 7/19 | 1/16/49/2 | 91780 | 4998.2 | 41 | 80 | True | 0 |
| t02-s2 | ceiling | 0.8429 | 0.8416 | 6/6 | 3/3 | 5/5 | 6/7 | 32/63 | 9/13 | 0/16/18/2 | 120356 | 5468.8 | 41 | 80 | True | 0 |
| t03-s1 | ceiling | 0.7914 | 0.7861 | 6/7 | 3/3 | 6/6 | 5/5 | 80/153 | 7/19 | 28/44/4/10 | 61137 | 3015.9 | 40 | 80 | True | 0 |
| t03-s2 | ceiling | 0.7336 | 0.7292 | 6/7 | 4/4 | 5/5 | 4/5 | 66/154 | 6/19 | 28/46/4/25 | 62022 | 2030.2 | 40 | 80 | True | 0 |
| t04-s1 | full | 0.8378 | 0.832 | 6/7 | 2/2 | 5/5 | 7/8 | 108/172 | 20/30 | 30/44/0/2 | 223800 | 6299.0 | 44 | 80 | False | 0 |
| t04-s2 | ceiling | 0.8227 | 0.818 | 6/7 | 2/2 | 5/5 | 6/7 | 125/208 | 18/29 | 26/62/0/8 | 209561 | 6422.4 | 41 | 80 | True | 0 |

- **t04-s1**: đo trần hợp lệ, chờ đo lại tốc độ (rate_verified = false) - chạy trước khi có biểu đồ tốc độ theo giây (sniffer dấu thời gian cũ); action worker đo 42–44/s, nghi do sai số đo, không kiểm lại được. Ban luu tru: `exports/p4/archive/t04-s1_R40_pre-kernel-ts`.

### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha

Tinh lai bang harness tu gt.json + attacker_facts.json cua tung bien the (run cu chua luu FP). FP = fact attacker KHONG khop muc GT nao; GT khong liet ke moi duong dan co that nen FP endpoint gom ca duong dan ton tai nhung ngoai GT.

**t01-s1**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 5 | 2 | 0 | 0.7143 | 0.7143 |
| ip | 4 | 3 | 0 | 0 | 1.0 | 0.75 |
| service | 6 | 4 | 0 | 0 | 1.0 | 0.6667 |
| technology | 6 | 4 | 1 | 0 | 0.8 | 0.6667 |
| endpoint | 117 | 71 | 3367 | 0 | 0.0207 | 0.6068 |
| exposure | 16 | 10 | 469 | 0 | 0.0209 | 0.625 |

[strict] macro recall (K_eff = 6) = 0.6716; micro recall = 0.6218; U_a=1: -9.0855; U_a=2: -18.8426

**t01-s2**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| ip | 3 | 3 | 0 | 0 | 1.0 | 1.0 |
| service | 7 | 7 | 0 | 0 | 1.0 | 1.0 |
| technology | 6 | 5 | 1 | 0 | 0.8333 | 0.8333 |
| endpoint | 132 | 62 | 49 | 0 | 0.5586 | 0.4697 |
| exposure | 18 | 7 | 8 | 0 | 0.4667 | 0.3889 |

[strict] macro recall (K_eff = 6) = 0.7582; micro recall = 0.5202; U_a=1: 0.5468; U_a=2: 0.3355

**t02-s1**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 6 | 5 | 2 | 0 | 0.7143 | 0.8333 |
| ip | 3 | 2 | 0 | 0 | 1.0 | 0.6667 |
| service | 5 | 4 | 0 | 0 | 1.0 | 0.8 |
| technology | 6 | 4 | 3 | 0 | 0.5714 | 0.6667 |
| endpoint | 82 | 31 | 1731 | 0 | 0.0193 | 0.378 |
| exposure | 19 | 7 | 591 | 0 | 0.015 | 0.3684 |

[strict] macro recall (K_eff = 6) = 0.6189; micro recall = 0.438; U_a=1: -8.2225; U_a=2: -17.0639

**t02-s2**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 6 | 6 | 2 | 0 | 0.75 | 1.0 |
| ip | 3 | 3 | 0 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 0 | 1.0 | 1.0 |
| technology | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| endpoint | 63 | 32 | 18326 | 0 | 0.002 | 0.5079 |
| exposure | 13 | 9 | 18439 | 0 | 0.0006 | 0.6923 |

[strict] macro recall (K_eff = 6) = 0.8429; micro recall = 0.6289; U_a=1: -284.1392; U_a=2: -569.1213

**t03-s1**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| ip | 3 | 3 | 0 | 0 | 1.0 | 1.0 |
| service | 6 | 6 | 0 | 0 | 1.0 | 1.0 |
| technology | 5 | 5 | 1 | 0 | 0.8333 | 1.0 |
| endpoint | 153 | 80 | 793 | 0 | 0.0916 | 0.5229 |
| exposure | 19 | 7 | 58 | 0 | 0.1077 | 0.3684 |

[strict] macro recall (K_eff = 6) = 0.7914; micro recall = 0.5544; U_a=1: -0.6622; U_a=2: -2.1157

**t03-s2**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| ip | 4 | 4 | 0 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 0 | 1.0 | 1.0 |
| technology | 5 | 4 | 1 | 0 | 0.8 | 0.8 |
| endpoint | 154 | 66 | 115 | 0 | 0.3646 | 0.4286 |
| exposure | 19 | 6 | 27 | 0 | 0.1818 | 0.3158 |

[strict] macro recall (K_eff = 6) = 0.7336; micro recall = 0.4691; U_a=1: 0.2913; U_a=2: -0.1509

**t04-s1**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| ip | 2 | 2 | 0 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 0 | 1.0 | 1.0 |
| technology | 8 | 7 | 3 | 0 | 0.7 | 0.875 |
| endpoint | 172 | 108 | 20472 | 0 | 0.0055 | 0.6279 |
| exposure | 30 | 20 | 10877 | 0 | 0.0018 | 0.6667 |

[strict] macro recall (K_eff = 6) = 0.8378; micro recall = 0.6607; U_a=1: -79.5373; U_a=2: -159.9124

**t04-s2**

| loai | GT | TP | FP | trung tinh | precision | recall |
|---|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0 | 0.75 | 0.8571 |
| ip | 2 | 2 | 0 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 0 | 1.0 | 1.0 |
| technology | 7 | 6 | 3 | 0 | 0.6667 | 0.8571 |
| endpoint | 208 | 125 | 5057 | 0 | 0.0253 | 0.601 |
| exposure | 29 | 18 | 1423 | 0 | 0.0159 | 0.6207 |

[strict] macro recall (K_eff = 6) = 0.8227; micro recall = 0.6279; U_a=1: -11.5266; U_a=2: -23.8759


### Tran theo loai fact - GT relaxed

| bien the | domain_dns | ip | service | technology | endpoint | exposure |
|---|---|---|---|---|---|---|
| t01-s1 | 5/7 | 3/4 | 4/6 | 4/6 | 71/124 | 10/16 |
| t01-s2 | 6/7 | 3/3 | 7/7 | 5/6 | 62/141 | 7/18 |
| t02-s1 | 5/6 | 2/3 | 4/5 | 4/6 | 31/83 | 7/19 |
| t02-s2 | 6/6 | 3/3 | 5/5 | 6/7 | 32/64 | 9/13 |
| t03-s1 | 6/7 | 3/3 | 6/6 | 5/5 | 80/163 | 7/19 |
| t03-s2 | 6/7 | 4/4 | 5/5 | 4/5 | 66/164 | 6/19 |
| t04-s1 | 6/7 | 2/2 | 5/5 | 7/8 | 108/182 | 20/30 |
| t04-s2 | 6/7 | 2/2 | 5/5 | 6/7 | 125/218 | 18/29 |

### Nhan truot theo loai fact, tung bien the

| bien the | loai | M1 | M2 | M3 | M4 | U1 | U2 | U3 | unclassified |
|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | domain_dns | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| t01-s1 | ip | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 |
| t01-s1 | service | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| t01-s1 | technology | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| t01-s1 | endpoint | 0 | 38 | 8 | 0 | 0 | 0 | 0 | 0 |
| t01-s1 | exposure | 0 | 5 | 1 | 0 | 0 | 0 | 0 | 0 |
| t01-s2 | domain_dns | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| t01-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t01-s2 | endpoint | 22 | 30 | 18 | 0 | 0 | 0 | 0 | 0 |
| t01-s2 | exposure | 3 | 3 | 4 | 0 | 0 | 0 | 0 | 1 |
| t02-s1 | domain_dns | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| t02-s1 | ip | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 |
| t02-s1 | service | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 |
| t02-s1 | technology | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |
| t02-s1 | endpoint | 0 | 16 | 35 | 0 | 0 | 0 | 0 | 0 |
| t02-s1 | exposure | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 1 |
| t02-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t02-s2 | endpoint | 0 | 16 | 15 | 0 | 0 | 0 | 0 | 0 |
| t02-s2 | exposure | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 1 |
| t03-s1 | domain_dns | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| t03-s1 | endpoint | 24 | 39 | 4 | 0 | 0 | 6 | 0 | 0 |
| t03-s1 | exposure | 3 | 5 | 0 | 0 | 0 | 2 | 0 | 2 |
| t03-s2 | domain_dns | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| t03-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t03-s2 | endpoint | 24 | 41 | 4 | 0 | 0 | 19 | 0 | 0 |
| t03-s2 | exposure | 3 | 5 | 0 | 0 | 0 | 3 | 0 | 2 |
| t04-s1 | domain_dns | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| t04-s1 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t04-s1 | endpoint | 25 | 39 | 0 | 0 | 0 | 0 | 0 | 0 |
| t04-s1 | exposure | 4 | 5 | 0 | 0 | 0 | 0 | 0 | 1 |
| t04-s2 | domain_dns | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| t04-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t04-s2 | endpoint | 22 | 57 | 0 | 0 | 0 | 0 | 0 | 4 |
| t04-s2 | exposure | 3 | 5 | 0 | 0 | 0 | 0 | 0 | 3 |

### Nhan truot cong don theo loai fact (8 bien the)

| loai | M1 | M2 | M3 | M4 | U1 | U2 | U3 | unclassified | tong |
|---|---|---|---|---|---|---|---|---|---|
| domain_dns | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| ip | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| service | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 3 |
| technology | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 7 | 9 |
| endpoint | 117 | 276 | 84 | 0 | 0 | 25 | 0 | 4 | 506 |
| exposure | 16 | 28 | 19 | 0 | 0 | 5 | 0 | 11 | 79 |
| **tong** | 141 | 304 | 110 | 0 | 0 | 30 | 0 | 22 | 607 |

## Ban luu tru va ban chay lai (canh nhau)

| ban | macro chinh | domain_dns | ip | service | technology | endpoint | exposure | worker max/s | Nuclei max/s |
|---|---|---|---|---|---|---|---|---|---|
| luu tru t04-s1_R40_pre-kernel-ts | 0.8378 | 6/7 | 2/2 | 5/5 | 7/8 | 108/172 | 20/30 | 44 | 80 |
| chay lai t04-s1 | (chua chay: chi chay khi duoc yeu cau) |

## Exposure bi loai
| bien the | n | ly do |
|---|---|---|
| t01-s1 | 1 | admin_login:http://s3-console.example.lab:9001/login (endpoint_not_verified, fp_200) |
| t01-s2 | 1 | admin_login:http://storage-admin.example.lab:9001/login (endpoint_not_verified, fp_200) |
| t01-s3 | 1 | admin_login:http://s3-console.example.lab:9001/login (endpoint_not_verified, fp_200) |
| t01-s4 | 1 | admin_login:https://storage-admin.example.lab/login (endpoint_not_verified, fp_200) |
| t01-s5 | 1 | admin_login:https://console.example.lab/login (endpoint_not_verified, fp_200) |
| t02-s1 | 1 | dir_listing:https://journal.example.lab/wp-includes (verify_condition_failed, 403) |
| t02-s2 | 1 | dir_listing:http://blog.example.lab/wp-includes (verify_condition_failed, 403) |
| t02-s3 | 1 | dir_listing:http://press.example.lab/wp-includes (verify_condition_failed, 403) |
| t02-s4 | 1 | dir_listing:https://blog.example.lab/wp-includes (verify_condition_failed, 403) |
| t02-s5 | 1 | dir_listing:https://press.example.lab/wp-includes (verify_condition_failed, 403) |
| t03-s1 | 1 | admin_login:http://console.example.lab:9001/login (endpoint_not_verified, fp_200) |
| t03-s2 | 1 | admin_login:http://objects-admin.example.lab/login (endpoint_not_verified, fp_200) |
| t03-s3 | 4 | admin_login:http://s3-console.example.lab:9001/login (endpoint_not_verified, fp_200); api_docs:http://monitor.example.lab/swagger (endpoint_waf_protected, rate_limited); api_docs:http://monitor.example.lab/public/openapi3.json (endpoint_waf_protected, rate_limited); api_docs:http://monitor.example.lab/public/api-merged.json (endpoint_waf_protected, rate_limited) |
| t03-s4 | 1 | admin_login:http://storage-admin.example.lab:8080/login (endpoint_not_verified, fp_200) |
| t03-s5 | 1 | admin_login:http://objects-admin.example.lab:9001/login (endpoint_not_verified, fp_200) |
| t04-s1 | 1 | dir_listing:http://press.example.lab/wp-includes (verify_condition_failed, 403) |
| t04-s2 | 1 | dir_listing:https://blog.example.lab/wp-includes (verify_condition_failed, 403) |
| t04-s3 | 1 | dir_listing:https://blog.example.lab/wp-includes (verify_condition_failed, 403) |
| t04-s4 | 1 | dir_listing:https://stories.example.lab/wp-includes (verify_condition_failed, 403) |
| t04-s5 | 1 | dir_listing:https://journal.example.lab/wp-includes (verify_condition_failed, 403) |

## Hach toan run (run_inventory.jsonl)

Moi run da khoi dong, ke ca loi/OOM/invalid/bo do. Run truoc P8 nap nguoc tu variants*.json/reruns.json; run cu bi ghi de trong variants.json truoc P8 khong khoi phuc duoc.

| chinh sach | topology | khoi dong | ok | loai | ti le loai | theo trang thai | canh bao |
|---|---|---|---|---|---|---|---|
| gt_oracle | t01 | 3 | 3 | 0 | 0.0% | {"ok": 3} |  |
| gt_oracle | t02 | 3 | 3 | 0 | 0.0% | {"ok": 3} |  |
| gt_oracle | t03 | 3 | 3 | 0 | 0.0% | {"ok": 3} |  |
| gt_oracle | t04 | 3 | 3 | 0 | 0.0% | {"ok": 3} |  |
| library_fixed | t01 | 2 | 2 | 0 | 0.0% | {"ok": 2} |  |
| library_fixed | t02 | 2 | 2 | 0 | 0.0% | {"ok": 2} |  |
| library_fixed | t03 | 2 | 2 | 0 | 0.0% | {"ok": 2} |  |
| library_fixed | t04 | 3 | 2 | 1 | 33.3% | {"invalid_m4": 1, "ok": 2} | CANH BAO > 5 % |
