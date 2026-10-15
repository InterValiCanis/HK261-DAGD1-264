    # Ánh xạ phạm vi vào chuẩn (sản phẩm M1)

| Kỹ thuật recon | Loại | WSTG | ATT&CK | Ghi chú |
|---|---|---|---|---|
| Liệt kê subdomain (CT, passive DNS) | passive | INFO-04 | T1596.001/.003, T1590 | |
| WHOIS/RDAP, scan-DB (Shodan/Censys) | passive | INFO-01 | T1596.002/.005 | |
| Search engine / dorking / archive | passive | INFO-01 | T1593(.002) | ngoài 4 lõi |
| Fingerprint server / công nghệ | active | INFO-02,08,09 | T1595 (+T1592) | |
| Rà metafile (robots/sitemap) | active nhẹ | INFO-03 | — | |
| Content discovery (wordlist) | active | INFO-06/07 | T1595.003 | |
| Port/service scan | active | (hạ tầng) | T1595.001/.002 | |
| Map kiến trúc app | tổng hợp | INFO-10 | T1590 | |

**4 mã lõi:** TA0043 · T1590 · T1595 · T1596.
