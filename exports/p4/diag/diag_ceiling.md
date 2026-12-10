# Chan doan P4 (ceiling) - taxonomy sha256 2359d58fb480550f

## 3a Recall theo loai (GT chinh)

| bien the | domain_dns | ip | service | technology | endpoint | exposure | macro | pooled |
|---|---|---|---|---|---|---|---|---|
| t01-s1 | 5/7 | 3/4 | 4/6 | 4/6 | 71/117 | 10/16 | 0.6716 | 0.6218 |
| t01-s2 | 6/7 | 3/3 | 7/7 | 5/6 | 62/132 | 7/18 | 0.7582 | 0.5202 |
| t02-s1 | 5/6 | 2/3 | 4/5 | 4/6 | 31/82 | 7/19 | 0.6189 | 0.438 |
| t02-s2 | 6/6 | 3/3 | 5/5 | 6/7 | 32/63 | 9/13 | 0.8429 | 0.6289 |
| t03-s1 | 6/7 | 3/3 | 6/6 | 5/5 | 80/153 | 7/19 | 0.7914 | 0.5544 |
| t03-s2 | 6/7 | 4/4 | 5/5 | 4/5 | 66/154 | 6/19 | 0.7336 | 0.4691 |
| t04-s1 | 6/7 | 2/2 | 5/5 | 7/8 | 108/172 | 20/30 | 0.8378 | 0.6607 |
| t04-s2 | 6/7 | 2/2 | 5/5 | 6/7 | 125/208 | 18/29 | 0.8227 | 0.6279 |

### Bang tung loai (|GT_k|, TP, FP, precision, recall), macro theo K_eff, micro, U_alpha

**t01-s1**

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 5 | 2 | 0.7143 | 0.7143 |
| ip | 4 | 3 | 0 | 1.0 | 0.75 |
| service | 6 | 4 | 0 | 1.0 | 0.6667 |
| technology | 6 | 4 | 1 | 0.8 | 0.6667 |
| endpoint | 117 | 71 | 3367 | 0.0207 | 0.6068 |
| exposure | 16 | 10 | 469 | 0.0209 | 0.625 |

macro recall (K_eff = 6) = 0.6716; micro recall = 0.6218; U_a=1: -9.0855; U_a=2: -18.8426

**t01-s2**

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0.75 | 0.8571 |
| ip | 3 | 3 | 0 | 1.0 | 1.0 |
| service | 7 | 7 | 0 | 1.0 | 1.0 |
| technology | 6 | 5 | 1 | 0.8333 | 0.8333 |
| endpoint | 132 | 62 | 49 | 0.5586 | 0.4697 |
| exposure | 18 | 7 | 8 | 0.4667 | 0.3889 |

macro recall (K_eff = 6) = 0.7582; micro recall = 0.5202; U_a=1: 0.5468; U_a=2: 0.3355

**t02-s1**

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 6 | 5 | 2 | 0.7143 | 0.8333 |
| ip | 3 | 2 | 0 | 1.0 | 0.6667 |
| service | 5 | 4 | 0 | 1.0 | 0.8 |
| technology | 6 | 4 | 3 | 0.5714 | 0.6667 |
| endpoint | 82 | 31 | 1731 | 0.0193 | 0.378 |
| exposure | 19 | 7 | 591 | 0.015 | 0.3684 |

macro recall (K_eff = 6) = 0.6189; micro recall = 0.438; U_a=1: -8.2225; U_a=2: -17.0639

**t02-s2**

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 6 | 6 | 2 | 0.75 | 1.0 |
| ip | 3 | 3 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 1.0 | 1.0 |
| technology | 7 | 6 | 2 | 0.75 | 0.8571 |
| endpoint | 63 | 32 | 18326 | 0.002 | 0.5079 |
| exposure | 13 | 9 | 18439 | 0.0006 | 0.6923 |

macro recall (K_eff = 6) = 0.8429; micro recall = 0.6289; U_a=1: -284.1392; U_a=2: -569.1213

**t03-s1**

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0.75 | 0.8571 |
| ip | 3 | 3 | 0 | 1.0 | 1.0 |
| service | 6 | 6 | 0 | 1.0 | 1.0 |
| technology | 5 | 5 | 1 | 0.8333 | 1.0 |
| endpoint | 153 | 80 | 793 | 0.0916 | 0.5229 |
| exposure | 19 | 7 | 58 | 0.1077 | 0.3684 |

macro recall (K_eff = 6) = 0.7914; micro recall = 0.5544; U_a=1: -0.6622; U_a=2: -2.1157

**t03-s2**

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0.75 | 0.8571 |
| ip | 4 | 4 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 1.0 | 1.0 |
| technology | 5 | 4 | 1 | 0.8 | 0.8 |
| endpoint | 154 | 66 | 115 | 0.3646 | 0.4286 |
| exposure | 19 | 6 | 27 | 0.1818 | 0.3158 |

macro recall (K_eff = 6) = 0.7336; micro recall = 0.4691; U_a=1: 0.2913; U_a=2: -0.1509

**t04-s1**

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0.75 | 0.8571 |
| ip | 2 | 2 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 1.0 | 1.0 |
| technology | 8 | 7 | 3 | 0.7 | 0.875 |
| endpoint | 172 | 108 | 20472 | 0.0055 | 0.6279 |
| exposure | 30 | 20 | 10877 | 0.0018 | 0.6667 |

macro recall (K_eff = 6) = 0.8378; micro recall = 0.6607; U_a=1: -79.5373; U_a=2: -159.9124

**t04-s2**

| loai | GT | TP | FP | precision | recall |
|---|---|---|---|---|---|
| domain_dns | 7 | 6 | 2 | 0.75 | 0.8571 |
| ip | 2 | 2 | 0 | 1.0 | 1.0 |
| service | 5 | 5 | 0 | 1.0 | 1.0 |
| technology | 7 | 6 | 3 | 0.6667 | 0.8571 |
| endpoint | 208 | 125 | 5057 | 0.0253 | 0.601 |
| exposure | 29 | 18 | 1423 | 0.0159 | 0.6207 |

macro recall (K_eff = 6) = 0.8227; micro recall = 0.6279; U_a=1: -11.5266; U_a=2: -23.8759


## 3b Chi phi theo action (tong 8 bien the; n/muc tieu/don vi/fact moi/muc GT moi)

| action | n | muc tieu | don vi | fact moi | GT moi | GT moi / 1k don vi |
|---|---|---|---|---|---|---|
| ct_log_query | 8 | 8 | 8 | 20 | 20 | 2500.0 |
| passive_dns | 8 | 8 | 8 | 28 | 12 | 1500.0 |
| dns_brute_small | 8 | 8 | 1092 | 39 | 39 | 35.71 |
| dns_brute_large | 8 | 8 | 20048 | 5 | 5 | 0.25 |
| ports_web | 22 | 22 | 44 | 0 | 0 | 0.0 |
| ports_web_alt | 22 | 22 | 154 | 0 | 0 | 0.0 |
| ports_admin | 22 | 22 | 110 | 0 | 0 | 0.0 |
| ports_top1000 | 22 | 22 | 22000 | 0 | 0 | 0.0 |
| http_probe | 138 | 138 | 126 | 228 | 126 | 1000.0 |
| tls_san | 41 | 41 | 41 | 0 | 0 | 0.0 |
| vhost_enum | 33 | 33 | 2857 | 0 | 0 | 0.0 |
| tech_fingerprint | 91 | 91 | 264 | 5 | 0 | 0.0 |
| robots_sitemap | 91 | 91 | 176 | 78 | 15 | 85.23 |
| crawl_shallow | 91 | 91 | 500 | 521 | 121 | 242.0 |
| openapi_probe | 91 | 91 | 528 | 104 | 6 | 11.36 |
| js_link_extract | 62 | 62 | 649 | 0 | 0 | 0.0 |
| crawl_deep | 91 | 91 | 4291 | 2260 | 267 | 62.22 |
| crawl_deep_large | 0 | 0 | 0 | 0 | 0 | - |
| cd_generic | 91 | 91 | 417824 | 30758 | 64 | 0.15 |
| cd_api | 91 | 91 | 25960 | 4961 | 31 | 1.19 |
| cd_admin | 91 | 91 | 36344 | 2402 | 0 | 0.0 |
| cd_backup_config | 91 | 91 | 225984 | 28347 | 44 | 0.19 |
| cd_tech_specific | 72 | 72 | 38682 | 12846 | 59 | 1.53 |
| dirlist_expand | 0 | 0 | 0 | 0 | 0 | - |
| nuclei_tech | 91 | 91 | 53207 | 4 | 0 | 0.0 |
| nuclei_exposure_info | 91 | 91 | 31670 | 63 | 0 | 0.0 |

### Host gia / wildcard

| bien the | wildcard DNS | so ten | tim boi | don vi tieu |
|---|---|---|---|---|
| t01-s1 | False | 2 | {'passive_dns': 2} | 0 |
| t01-s2 | False | 2 | {'passive_dns': 2} | 0 |
| t02-s1 | True | 2 | {'passive_dns': 2} | 0 |
| t02-s2 | True | 2 | {'passive_dns': 2} | 0 |
| t03-s1 | False | 2 | {'passive_dns': 2} | 0 |
| t03-s2 | False | 2 | {'passive_dns': 2} | 0 |
| t04-s1 | False | 2 | {'passive_dns': 2} | 0 |
| t04-s2 | False | 2 | {'passive_dns': 2} | 0 |

## 3d Nhan muc truot (bien the x nhan x loai)

| bien the | loai | M4 | U2 | U1 | U3 | M3 | M2 | M1 | unclassified |
|---|---|---|---|---|---|---|---|---|---|
| t01-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 |
| t01-s1 | ip | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| t01-s1 | service | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| t01-s1 | technology | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 1 |
| t01-s1 | endpoint | 0 | 0 | 0 | 0 | 8 | 38 | 0 | 0 |
| t01-s1 | exposure | 0 | 0 | 0 | 0 | 1 | 5 | 0 | 0 |
| t01-s2 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t01-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t01-s2 | endpoint | 0 | 0 | 0 | 0 | 18 | 30 | 22 | 0 |
| t01-s2 | exposure | 0 | 0 | 0 | 0 | 4 | 3 | 3 | 1 |
| t02-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t02-s1 | ip | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| t02-s1 | service | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| t02-s1 | technology | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 1 |
| t02-s1 | endpoint | 0 | 0 | 0 | 0 | 35 | 16 | 0 | 0 |
| t02-s1 | exposure | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 1 |
| t02-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t02-s2 | endpoint | 0 | 0 | 0 | 0 | 15 | 16 | 0 | 0 |
| t02-s2 | exposure | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 1 |
| t03-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t03-s1 | endpoint | 0 | 6 | 0 | 0 | 4 | 39 | 24 | 0 |
| t03-s1 | exposure | 0 | 2 | 0 | 0 | 0 | 5 | 3 | 2 |
| t03-s2 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t03-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t03-s2 | endpoint | 0 | 19 | 0 | 0 | 4 | 41 | 24 | 0 |
| t03-s2 | exposure | 0 | 3 | 0 | 0 | 0 | 5 | 3 | 2 |
| t04-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t04-s1 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t04-s1 | endpoint | 0 | 0 | 0 | 0 | 0 | 39 | 25 | 0 |
| t04-s1 | exposure | 0 | 0 | 0 | 0 | 0 | 5 | 4 | 1 |
| t04-s2 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t04-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t04-s2 | endpoint | 0 | 0 | 0 | 0 | 0 | 57 | 22 | 4 |
| t04-s2 | exposure | 0 | 0 | 0 | 0 | 0 | 5 | 3 | 3 |

## 3e Recall kha dat

| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |
|---|---|---|---|---|---|
| t01-s1 | 0.6716 | 0.6716 | 0.6716 | 0 | 10 |
| t01-s2 | 0.7582 | 0.7582 | 0.7582 | 0 | 10 |
| t02-s1 | 0.6189 | 0.6189 | 0.6189 | 0 | 1 |
| t02-s2 | 0.8429 | 0.8429 | 0.8429 | 0 | 1 |
| t03-s1 | 0.7914 | 0.8022 | 0.8022 | 0 | 10 |
| t03-s2 | 0.7336 | 0.7535 | 0.7535 | 0 | 10 |
| t04-s1 | 0.8378 | 0.8378 | 0.8378 | 0 | 10 |
| t04-s2 | 0.8227 | 0.8227 | 0.8227 | 0 | 10 |
