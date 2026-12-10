# Chan doan P4 (before) - taxonomy sha256 2359d58fb480550f

## 3a Recall theo loai (GT chinh)

| bien the | domain_dns | ip | service | technology | endpoint | exposure | macro | pooled |
|---|---|---|---|---|---|---|---|---|
| t01-s1 | 5/7 | 3/4 | 4/6 | 4/6 | 71/117 | 10/16 | 0.6716 | 0.6218 |
| t01-s2 | 6/7 | 3/3 | 7/7 | 5/6 | 62/132 | 7/18 | 0.7582 | 0.5202 |
| t02-s1 | 5/6 | 2/3 | 4/5 | 4/6 | 40/82 | 9/19 | 0.6547 | 0.5289 |
| t02-s2 | 6/6 | 3/3 | 5/5 | 4/7 | 16/63 | 7/13 | 0.7273 | 0.4227 |
| t03-s1 | 6/7 | 3/3 | 6/6 | 5/5 | 71/153 | 6/19 | 0.7728 | 0.5026 |
| t03-s2 | 6/7 | 4/4 | 5/5 | 4/5 | 66/154 | 7/19 | 0.7424 | 0.4742 |
| t04-s1 | 6/7 | 2/2 | 5/5 | 7/8 | 107/172 | 19/30 | 0.8312 | 0.6518 |
| t04-s2 | 6/7 | 2/2 | 5/5 | 6/7 | 124/208 | 17/29 | 0.8161 | 0.6202 |

## 3b Chi phi theo action (tong 8 bien the; n/muc tieu/don vi/fact moi/muc GT moi)

| action | n | muc tieu | don vi | fact moi | GT moi | GT moi / 1k don vi |
|---|---|---|---|---|---|---|
| ct_log_query | 8 | 8 | 8 | 20 | 20 | 2500.0 |
| passive_dns | 8 | 8 | 8 | 28 | 12 | 1500.0 |
| dns_brute_small | 8 | 8 | 861 | 38 | 38 | 44.13 |
| dns_brute_large | 8 | 8 | 16028 | 5 | 5 | 0.31 |
| ports_web | 22 | 22 | 44 | 0 | 0 | 0.0 |
| ports_web_alt | 22 | 22 | 154 | 0 | 0 | 0.0 |
| ports_admin | 22 | 22 | 110 | 0 | 0 | 0.0 |
| ports_top1000 | 22 | 22 | 22000 | 0 | 0 | 0.0 |
| http_probe | 155 | 155 | 143 | 265 | 126 | 881.12 |
| tls_san | 48 | 48 | 48 | 0 | 0 | 0.0 |
| vhost_enum | 33 | 33 | 2829 | 98 | 1 | 0.35 |
| tech_fingerprint | 108 | 108 | 315 | 5 | 0 | 0.0 |
| robots_sitemap | 108 | 108 | 210 | 97 | 18 | 85.71 |
| crawl_shallow | 108 | 108 | 565 | 547 | 130 | 230.09 |
| openapi_probe | 108 | 108 | 630 | 142 | 6 | 9.52 |
| js_link_extract | 66 | 66 | 797 | 0 | 0 | 0.0 |
| crawl_deep | 108 | 108 | 4247 | 2165 | 264 | 62.16 |
| cd_generic | 108 | 108 | 494339 | 49871 | 56 | 0.11 |
| cd_api | 108 | 108 | 30975 | 5852 | 24 | 0.77 |
| cd_admin | 108 | 108 | 43365 | 4000 | 0 | 0.0 |
| cd_backup_config | 108 | 108 | 269640 | 38213 | 42 | 0.16 |
| cd_tech_specific | 81 | 81 | 44708 | 17785 | 45 | 1.01 |
| nuclei_tech | 108 | 108 | 61621 | 4 | 0 | 0.0 |
| nuclei_exposure_info | 108 | 108 | 36792 | 63 | 0 | 0.0 |

### Host gia / wildcard

| bien the | wildcard DNS | so ten | tim boi | don vi tieu |
|---|---|---|---|---|
| t01-s1 | False | 2 | {'passive_dns': 2} | 0 |
| t01-s2 | False | 2 | {'passive_dns': 2} | 0 |
| t02-s1 | True | 2 | {'passive_dns': 2} | 57639 |
| t02-s2 | True | 99 | {'vhost_enum': 97, 'passive_dns': 2} | 61588 |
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
| t01-s1 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| t01-s1 | endpoint | 0 | 0 | 0 | 0 | 8 | 38 | 0 | 0 |
| t01-s1 | exposure | 0 | 0 | 0 | 0 | 1 | 5 | 0 | 0 |
| t01-s2 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t01-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t01-s2 | endpoint | 0 | 0 | 0 | 0 | 18 | 30 | 22 | 0 |
| t01-s2 | exposure | 0 | 0 | 0 | 0 | 4 | 3 | 3 | 1 |
| t02-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t02-s1 | ip | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| t02-s1 | service | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| t02-s1 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| t02-s1 | endpoint | 0 | 0 | 0 | 0 | 20 | 22 | 0 | 0 |
| t02-s1 | exposure | 0 | 0 | 0 | 0 | 6 | 1 | 0 | 3 |
| t02-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 |
| t02-s2 | endpoint | 0 | 0 | 0 | 0 | 41 | 6 | 0 | 0 |
| t02-s2 | exposure | 0 | 0 | 0 | 0 | 3 | 1 | 0 | 2 |
| t03-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t03-s1 | endpoint | 0 | 15 | 0 | 0 | 4 | 39 | 24 | 0 |
| t03-s1 | exposure | 0 | 3 | 0 | 0 | 0 | 5 | 3 | 2 |
| t03-s2 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t03-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t03-s2 | endpoint | 3 | 16 | 0 | 0 | 4 | 41 | 24 | 0 |
| t03-s2 | exposure | 0 | 2 | 0 | 0 | 0 | 5 | 3 | 2 |
| t04-s1 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t04-s1 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t04-s1 | endpoint | 1 | 0 | 0 | 0 | 0 | 39 | 25 | 0 |
| t04-s1 | exposure | 1 | 0 | 0 | 0 | 0 | 5 | 4 | 1 |
| t04-s2 | domain_dns | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| t04-s2 | technology | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| t04-s2 | endpoint | 1 | 0 | 0 | 0 | 0 | 57 | 22 | 4 |
| t04-s2 | exposure | 1 | 0 | 0 | 0 | 0 | 5 | 3 | 3 |

## 3e Recall kha dat

| bien the | macro goc | (i) bo U1-U3 | (ii) bo them M4 | so M4 (loi do) | ung vien U3 (khong gan) |
|---|---|---|---|---|---|
| t01-s1 | 0.6716 | 0.6716 | 0.6716 | 0 | 10 |
| t01-s2 | 0.7582 | 0.7582 | 0.7582 | 0 | 10 |
| t02-s1 | 0.6547 | 0.6547 | 0.6547 | 0 | 1 |
| t02-s2 | 0.7273 | 0.7273 | 0.7273 | 0 | 1 |
| t03-s1 | 0.7728 | 0.7911 | 0.7911 | 0 | 10 |
| t03-s2 | 0.7424 | 0.7579 | 0.7596 | 3 | 10 |
| t04-s1 | 0.8312 | 0.8312 | 0.8355 | 2 | 10 |
| t04-s2 | 0.8161 | 0.8161 | 0.8201 | 2 | 10 |
