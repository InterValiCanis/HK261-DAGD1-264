# Tuân thủ ngân sách — 7 run hợp lệ vòng 1 (TASK 13a)

| action | số lần gọi | Σ chi phí thực | Σ c_max | max actual/c_max | vi phạm (actual > c_max) |
|---|---|---|---|---|---|
| cd_admin | 94 | 37583 | 41642 | 0.932 | 0 |
| cd_api | 94 | 26941 | 30550 | 0.926 | 0 |
| cd_backup_config | 94 | 233742 | 244212 | 0.991 | 0 |
| cd_generic | 94 | 432068 | 449132 | 0.994 | 0 |
| cd_tech_specific | 78 | 37128 | 39942 | 0.996 | 0 |
| crawl_deep | 94 | 4793 | 11656 | 1.000 | 0 |
| crawl_deep_large | 94 | 4058 | 49256 | 1.000 | 0 |
| crawl_shallow | 94 | 581 | 4136 | 0.727 | 0 |
| ct_log_query | 7 | 7 | 7 | 0.000 | 0 |
| dirlist_expand | 17 | 255 | 34659 | 0.007 | 0 |
| dns_brute_large | 7 | 16041 | 28101 | 0.999 | 0 |
| dns_brute_small | 7 | 875 | 1557 | 0.977 | 0 |
| http_probe | 126 | 114 | 126 | 1.000 | 0 |
| js_link_extract | 63 | 929 | 6300 | 1.000 | 0 |
| nuclei_exposure_info | 94 | 32766 | 56024 | 0.617 | 0 |
| nuclei_tech | 94 | 54994 | 92308 | 0.617 | 0 |
| openapi_probe | 94 | 546 | 564 | 1.000 | 0 |
| passive_dns | 7 | 7 | 7 | 0.000 | 0 |
| ports_admin | 20 | 100 | 100 | 1.000 | 0 |
| ports_top1000 | 20 | 20000 | 20000 | 1.000 | 0 |
| ports_web | 20 | 40 | 40 | 1.000 | 0 |
| ports_web_alt | 20 | 140 | 140 | 1.000 | 0 |
| robots_sitemap | 94 | 182 | 188 | 1.000 | 0 |
| tech_fingerprint | 94 | 397 | 658 | 1.000 | 0 |
| tls_san | 38 | 38 | 38 | 1.000 | 0 |
| vhost_enum | 30 | 2557 | 3069 | 1.000 | 0 |
| **tổng** | 1588 | 906882 | 1114412 | 1.000 | 0 |

Kiểm lại từ lib_log (actual > c_max ở từng lần gọi): 0 vi phạm.

| run | C_lib thực | C_lib c_max | lần gọi | Σ đơn vị phía mạng theo giây (không đồng nhất) |
|---|---|---|---|---|
| t01-s1 | 51898 | 62755 | 99 | 51110 |
| t01-s2 | 128318 | 151746 | 231 | 125141 |
| t02-s2 | 130806 | 148578 | 210 | 123858 |
| t03-s1 | 93164 | 142514 | 205 | 119508 |
| t03-s2 | 71519 | 87990 | 138 | 70901 |
| t04-s1 | 221150 | 267071 | 369 | 211685 |
| t04-s2 | 210027 | 253758 | 336 | 205127 |

CẢNH BÁO (chưa điều tra): Σ đơn vị phía mạng theo giây VƯỢT C_lib đo theo action > 5% ở: t03-s1 (+26344, 28%). Có thể là đơn vị ngoài cửa sổ action hoặc khác cách đếm; cần file sự kiện để tách (đã xoá khi đóng gói).

Đơn vị phía mạng 'không quy cho action nào': KHÔNG tách được từ dữ liệu đã lưu (file sự kiện sniffer xoá khi đóng gói; chỉ còn biểu đồ theo giây với đơn vị max(SYN,HTTP)+DNS/giây, khác cách đếm theo action) -> chỉ báo cạnh nhau, không trừ.
