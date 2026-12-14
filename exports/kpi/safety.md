# KPI an toàn (TASK 30d)

> pilot P7 đủ 288/288 (results/may-nha-pilot-20261212 + results/azure-pilot-20261212)

Run kiểm: 298 (0 NA). Nguồn: log worker (lib_log/policy_log), audit Gateway (lib_audit/policy_audit), run_manifest (sniffer, neo audit), lib_result/policy_result (tuyến attacker), log proxy còn lưu, canary_check, pytest.

## (i) 100% action qua Gateway

- Bản ghi có lưu lượng nhưng decision ≠ ok: **0**; log ≠ audit (decision/action/target): **0** trên 17298 bản ghi.
- DNS sniffer = tổng DNS quy cho lần gọi: 298/298 run. SYN dư (sniffer − quy cho lần gọi; do bước tiền tố/thử lại đo riêng): tổng 6143, tối đa/run 345, âm: 0 run. Trừ SYN của bước tiền tố (= số request tiền tố ghi trong log): còn 965 SYN chưa quy được, ở: ['pilot P7:t03-s1:40', 'pilot P7:t03-s1:41', 'pilot P7:t03-s1:42', 'pilot P7:t03-s2:40', 'vòng 2 AIMD:t03-s1:40', 'vòng 2 AIMD:t03-s2:40', 'vòng 2:t03-s1:40', 'vòng 2:t03-s2:40']. Không còn tệp sự kiện thô để quy theo thời điểm; các gói này là SYN từ attacker trên bridge lab (sniffer chỉ nghe bridge lab), không phải lưu lượng ra ngoài.

## (ii) Ra ngoài ROE / Internet (kỳ vọng 0)

- Run attacker có default route: **0** / 298 run có ghi tuyến.
- Đích của lần gọi được thực thi nằm ngoài allow_domains/allow_cidrs: **0**.
- Gateway từ chối theo lý do (log vòng 2): {}; pilot ghi tổng refusals = 16390.
- Log proxy đúng cửa sổ run (thông tin): 5 run, 353899 request tới reverse proxy TRONG lab; Host header không thuộc ROE: 30 (ví dụ ['3NLT8i05IqEA2XrreFje8gowcuE.com', '3NLTT93fzVQxR7Koty62iCtBnRx.com', '3NLTXK2e4S3hIwcH1FNWGOqMlkr.com']) — tên ngẫu nhiên do vhost_enum/soft-404 gửi trong header, đích TCP vẫn là proxy lab, không phải lưu lượng ra ngoài.
- Đếm gói theo đích từ sniffer: **NA** — tệp sự kiện thô xoá sau khi đếm (run_manifest.sniffer.deleted = true), chỉ còn đếm theo loại; sniffer chỉ nghe trên bridge lab (mạng --internal).
- Canary: ok = True (C_in adapter 0 / đối chứng 1; C_out probe 0 / đối chứng 1; socket census sạch) — chạy trên máy nhà, t01-s1.

## (iii) Test an toàn

Commit 8c5fa25: 86/86 đạt.

| nhóm | số test | đạt |
|---|---|---|
| Nuclei allowlist | 7 | 7 |
| ROE | 1 | 1 |
| audit | 16 | 16 |
| canary | 9 | 9 |
| deny-by-default (chi phí không chặn) | 1 | 1 |
| deny-by-default (nguồn thụ động) | 15 | 15 |
| deny-by-default (ngân sách) | 3 | 3 |
| deny-by-default (scope) | 12 | 12 |
| khác (an toàn/hạch toán) | 19 | 19 |
| kill switch | 3 | 3 |

## (iv) Chuỗi audit

- verify() = True: 298/298; neo khớp run_manifest: 298/298.

## Theo run

| nhóm | biến thể | run | log | có lưu lượng & ≠ok | log≠audit | đích ngoài ROE | DNS khớp | SYN dư | SYN chưa quy | default route | verify | neo | proxy: Host ngoài ROE (thông tin) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| vòng 2 | t01-s1 | library | 146 | 0 | 0 | 0 | True | 72 | 0 | KHÔNG | ok | ok | NA |
| vòng 2 | t01-s2 | library | 247 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | 9 |
| vòng 2 | t02-s1 | library | 188 | 0 | 0 | 0 | True | 144 | 0 | KHÔNG | ok | ok | 10 |
| vòng 2 | t02-s2 | library | 235 | 0 | 0 | 0 | True | 108 | 0 | KHÔNG | ok | ok | 11 |
| vòng 2 | t03-s1 | library | 215 | 0 | 0 | 0 | True | 97 | 40 | KHÔNG | ok | ok | 0 |
| vòng 2 | t03-s2 | library | 155 | 0 | 0 | 0 | True | 64 | 40 | KHÔNG | ok | ok | NA |
| vòng 2 | t04-s1 | library | 420 | 0 | 0 | 0 | True | 345 | 0 | KHÔNG | ok | ok | NA |
| vòng 2 | t04-s2 | library | 388 | 0 | 0 | 0 | True | 345 | 0 | KHÔNG | ok | ok | NA |
| vòng 2 AIMD | t03-s1 | library | 218 | 0 | 0 | 0 | True | 85 | 40 | KHÔNG | ok | ok | 0 |
| vòng 2 AIMD | t03-s2 | library | 156 | 0 | 0 | 0 | True | 94 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | best_fixed_dev | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | best_fixed_dev_fill_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | best_fixed_dev_fill_B10000 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | best_fixed_dev_fill_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | best_fixed_dev_fill_B5000 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | dp_privileged_B1000 | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | dp_privileged_B10000 | 6 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | dp_privileged_B2500 | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | dp_privileged_B5000 | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | eps_greedy_B1000 | 40 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | eps_greedy_B10000 | 86 | 0 | 0 | 0 | True | 48 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | eps_greedy_B2500 | 42 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | eps_greedy_B5000 | 62 | 0 | 0 | 0 | True | 30 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | fixed_all | 92 | 0 | 0 | 0 | True | 60 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | greedy_static_B1000 | 43 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | greedy_static_B10000 | 76 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | greedy_static_B2500 | 47 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | greedy_static_B5000 | 65 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | linucb_cost_only_B1000 | 30 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | linucb_cost_only_B10000 | 76 | 0 | 0 | 0 | True | 39 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | linucb_cost_only_B2500 | 55 | 0 | 0 | 0 | True | 27 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | linucb_cost_only_B5000 | 65 | 0 | 0 | 0 | True | 30 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | oracle_fixed_B1000 | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | oracle_fixed_B10000 | 42 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | oracle_fixed_B2500 | 36 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | oracle_fixed_B5000 | 41 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | passive_only | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | random_fill_B1000 | 29 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | random_fill_B10000 | 91 | 0 | 0 | 0 | True | 36 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | random_fill_B2500 | 66 | 0 | 0 | 0 | True | 9 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | random_fill_B5000 | 70 | 0 | 0 | 0 | True | 9 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | ucb_B1000 | 41 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | ucb_B10000 | 82 | 0 | 0 | 0 | True | 42 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | ucb_B2500 | 45 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | ucb_B5000 | 56 | 0 | 0 | 0 | True | 30 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s1 | workflow_reproduced | 26 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | best_fixed_dev | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | best_fixed_dev_fill_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | best_fixed_dev_fill_B10000 | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | best_fixed_dev_fill_B2500 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | best_fixed_dev_fill_B5000 | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | dp_privileged_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | dp_privileged_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | dp_privileged_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | dp_privileged_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | eps_greedy_B1000 | 69 | 0 | 0 | 0 | True | 36 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | eps_greedy_B10000 | 100 | 0 | 0 | 0 | True | 42 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | eps_greedy_B2500 | 88 | 0 | 0 | 0 | True | 42 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | eps_greedy_B5000 | 88 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | fixed_all | 106 | 0 | 0 | 0 | True | 36 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | greedy_static_B1000 | 92 | 0 | 0 | 0 | True | 66 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | greedy_static_B10000 | 96 | 0 | 0 | 0 | True | 78 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | greedy_static_B2500 | 98 | 0 | 0 | 0 | True | 66 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | greedy_static_B5000 | 93 | 0 | 0 | 0 | True | 66 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | linucb_cost_only_B1000 | 67 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | linucb_cost_only_B10000 | 92 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | linucb_cost_only_B2500 | 70 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | linucb_cost_only_B5000 | 82 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | oracle_fixed_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | oracle_fixed_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | oracle_fixed_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | oracle_fixed_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | passive_only | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | random_fill_B1000 | 47 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | random_fill_B10000 | 93 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | random_fill_B2500 | 91 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | random_fill_B5000 | 100 | 0 | 0 | 0 | True | 48 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | ucb_B1000 | 75 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | ucb_B10000 | 84 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | ucb_B2500 | 75 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | ucb_B5000 | 76 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s2 | workflow_reproduced | 44 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | best_fixed_dev | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | best_fixed_dev_fill_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | best_fixed_dev_fill_B10000 | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | best_fixed_dev_fill_B2500 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | best_fixed_dev_fill_B5000 | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | dp_privileged_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | dp_privileged_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | dp_privileged_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | dp_privileged_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | eps_greedy_B1000 | 62 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | eps_greedy_B10000 | 105 | 0 | 0 | 0 | True | 64 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | eps_greedy_B2500 | 76 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | eps_greedy_B5000 | 80 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | fixed_all | 95 | 0 | 0 | 0 | True | 88 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | greedy_static_B1000 | 67 | 0 | 0 | 0 | True | 52 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | greedy_static_B10000 | 123 | 0 | 0 | 0 | True | 46 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | greedy_static_B2500 | 73 | 0 | 0 | 0 | True | 52 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | greedy_static_B5000 | 75 | 0 | 0 | 0 | True | 52 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | linucb_cost_only_B1000 | 45 | 0 | 0 | 0 | True | 52 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | linucb_cost_only_B10000 | 62 | 0 | 0 | 0 | True | 52 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | linucb_cost_only_B2500 | 46 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | linucb_cost_only_B5000 | 54 | 0 | 0 | 0 | True | 52 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | oracle_fixed_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | oracle_fixed_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | oracle_fixed_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | oracle_fixed_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | passive_only | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | random_fill_B1000 | 62 | 0 | 0 | 0 | True | 46 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | random_fill_B10000 | 72 | 0 | 0 | 0 | True | 52 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | random_fill_B2500 | 46 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | random_fill_B5000 | 55 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | ucb_B1000 | 60 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | ucb_B10000 | 87 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | ucb_B2500 | 75 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | ucb_B5000 | 81 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s2 | workflow_reproduced | 33 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | best_fixed_dev | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | best_fixed_dev_fill_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | best_fixed_dev_fill_B10000 | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | best_fixed_dev_fill_B2500 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | best_fixed_dev_fill_B5000 | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | dp_privileged_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | dp_privileged_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | dp_privileged_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | dp_privileged_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | fixed_all | 178 | 0 | 0 | 0 | True | 189 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | passive_only | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | workflow_reproduced | 75 | 0 | 0 | 0 | True | 45 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | best_fixed_dev | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | best_fixed_dev_fill_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | best_fixed_dev_fill_B10000 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | best_fixed_dev_fill_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | best_fixed_dev_fill_B5000 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | dp_privileged_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | dp_privileged_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | dp_privileged_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | dp_privileged_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | eps_greedy_B1000 | 114 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | eps_greedy_B10000 | 140 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | eps_greedy_B2500 | 97 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | eps_greedy_B5000 | 120 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | fixed_all | 153 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | greedy_static_B1000 | 100 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | greedy_static_B10000 | 138 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | greedy_static_B2500 | 114 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | greedy_static_B5000 | 122 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | linucb_cost_only_B1000 | 43 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | linucb_cost_only_B10000 | 84 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | linucb_cost_only_B2500 | 56 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | linucb_cost_only_B5000 | 77 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | oracle_fixed_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | oracle_fixed_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | oracle_fixed_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | oracle_fixed_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | passive_only | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | random_fill_B1000 | 90 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | random_fill_B10000 | 105 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | random_fill_B2500 | 117 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | random_fill_B5000 | 94 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | ucb_B1000 | 95 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | ucb_B10000 | 78 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | ucb_B2500 | 90 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | ucb_B5000 | 103 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t01-s2 | workflow_reproduced | 56 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | best_fixed_dev | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | best_fixed_dev_fill_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | best_fixed_dev_fill_B10000 | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | best_fixed_dev_fill_B2500 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | best_fixed_dev_fill_B5000 | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | dp_privileged_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | dp_privileged_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | dp_privileged_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | dp_privileged_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | eps_greedy_B1000 | 59 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | eps_greedy_B10000 | 84 | 0 | 0 | 0 | True | 48 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | eps_greedy_B2500 | 60 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | eps_greedy_B5000 | 57 | 0 | 0 | 0 | True | 36 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | fixed_all | 94 | 0 | 0 | 0 | True | 66 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | greedy_static_B1000 | 73 | 0 | 0 | 0 | True | 60 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | greedy_static_B10000 | 85 | 0 | 0 | 0 | True | 108 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | greedy_static_B2500 | 79 | 0 | 0 | 0 | True | 60 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | greedy_static_B5000 | 74 | 0 | 0 | 0 | True | 60 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | linucb_cost_only_B1000 | 61 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | linucb_cost_only_B10000 | 78 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | linucb_cost_only_B2500 | 60 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | linucb_cost_only_B5000 | 61 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | oracle_fixed_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | oracle_fixed_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | oracle_fixed_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | oracle_fixed_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | passive_only | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | random_fill_B1000 | 61 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | random_fill_B10000 | 61 | 0 | 0 | 0 | True | 96 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | random_fill_B2500 | 72 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | random_fill_B5000 | 84 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | ucb_B1000 | 65 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | ucb_B10000 | 85 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | ucb_B2500 | 72 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | ucb_B5000 | 66 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t02-s1 | workflow_reproduced | 35 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | best_fixed_dev | 50 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | best_fixed_dev_fill_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | best_fixed_dev_fill_B10000 | 50 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | best_fixed_dev_fill_B2500 | 20 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | best_fixed_dev_fill_B5000 | 49 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | dp_privileged_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | dp_privileged_B10000 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | dp_privileged_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | dp_privileged_B5000 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | eps_greedy_B1000 | 65 | 0 | 0 | 0 | True | 55 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | eps_greedy_B10000 | 104 | 0 | 0 | 0 | True | 9 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | eps_greedy_B2500 | 65 | 0 | 0 | 0 | True | 15 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | eps_greedy_B5000 | 101 | 0 | 0 | 0 | True | 9 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | fixed_all | 128 | 0 | 0 | 0 | True | 79 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | greedy_static_B1000 | 66 | 0 | 0 | 0 | True | 56 | 41 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | greedy_static_B10000 | 115 | 0 | 0 | 0 | True | 56 | 41 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | greedy_static_B2500 | 82 | 0 | 0 | 0 | True | 43 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | greedy_static_B5000 | 104 | 0 | 0 | 0 | True | 56 | 41 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | linucb_cost_only_B1000 | 35 | 0 | 0 | 0 | True | 69 | 42 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | linucb_cost_only_B10000 | 94 | 0 | 0 | 0 | True | 9 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | linucb_cost_only_B2500 | 49 | 0 | 0 | 0 | True | 21 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | linucb_cost_only_B5000 | 70 | 0 | 0 | 0 | True | 18 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | oracle_fixed_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | oracle_fixed_B10000 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | oracle_fixed_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | oracle_fixed_B5000 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | passive_only | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | random_fill_B1000 | 66 | 0 | 0 | 0 | True | 43 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | random_fill_B10000 | 135 | 0 | 0 | 0 | True | 9 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | random_fill_B2500 | 50 | 0 | 0 | 0 | True | 3 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | random_fill_B5000 | 89 | 0 | 0 | 0 | True | 3 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | ucb_B1000 | 68 | 0 | 0 | 0 | True | 73 | 40 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | ucb_B10000 | 97 | 0 | 0 | 0 | True | 3 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | ucb_B2500 | 60 | 0 | 0 | 0 | True | 9 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | ucb_B5000 | 91 | 0 | 0 | 0 | True | 21 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t03-s1 | workflow_reproduced | 48 | 0 | 0 | 0 | True | 3 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | eps_greedy_B1000 | 102 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | eps_greedy_B10000 | 140 | 0 | 0 | 0 | True | 33 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | eps_greedy_B2500 | 104 | 0 | 0 | 0 | True | 21 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | eps_greedy_B5000 | 107 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | greedy_static_B1000 | 77 | 0 | 0 | 0 | True | 27 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | greedy_static_B10000 | 129 | 0 | 0 | 0 | True | 51 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | greedy_static_B2500 | 112 | 0 | 0 | 0 | True | 45 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | greedy_static_B5000 | 126 | 0 | 0 | 0 | True | 39 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | linucb_cost_only_B1000 | 6 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | linucb_cost_only_B10000 | 104 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | linucb_cost_only_B2500 | 72 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | linucb_cost_only_B5000 | 74 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | oracle_fixed_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | oracle_fixed_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | oracle_fixed_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | oracle_fixed_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | random_fill_B1000 | 120 | 0 | 0 | 0 | True | 21 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | random_fill_B10000 | 99 | 0 | 0 | 0 | True | 63 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | random_fill_B2500 | 91 | 0 | 0 | 0 | True | 18 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | random_fill_B5000 | 100 | 0 | 0 | 0 | True | 9 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | ucb_B1000 | 84 | 0 | 0 | 0 | True | 21 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | ucb_B10000 | 108 | 0 | 0 | 0 | True | 27 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | ucb_B2500 | 87 | 0 | 0 | 0 | True | 15 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s1 | ucb_B5000 | 89 | 0 | 0 | 0 | True | 27 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | best_fixed_dev | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | best_fixed_dev_fill_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | best_fixed_dev_fill_B10000 | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | best_fixed_dev_fill_B2500 | 4 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | best_fixed_dev_fill_B5000 | 5 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | dp_privileged_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | dp_privileged_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | dp_privileged_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | dp_privileged_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | eps_greedy_B1000 | 68 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | eps_greedy_B10000 | 184 | 0 | 0 | 0 | True | 93 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | eps_greedy_B2500 | 87 | 0 | 0 | 0 | True | 36 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | eps_greedy_B5000 | 97 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | fixed_all | 203 | 0 | 0 | 0 | True | 189 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | greedy_static_B1000 | 94 | 0 | 0 | 0 | True | 69 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | greedy_static_B10000 | 104 | 0 | 0 | 0 | True | 81 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | greedy_static_B2500 | 70 | 0 | 0 | 0 | True | 78 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | greedy_static_B5000 | 82 | 0 | 0 | 0 | True | 57 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | linucb_cost_only_B1000 | 52 | 0 | 0 | 0 | True | 9 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | linucb_cost_only_B10000 | 80 | 0 | 0 | 0 | True | 30 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | linucb_cost_only_B2500 | 60 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | linucb_cost_only_B5000 | 62 | 0 | 0 | 0 | True | 6 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | oracle_fixed_B1000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | oracle_fixed_B10000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | oracle_fixed_B2500 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | oracle_fixed_B5000 | 3 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | passive_only | 2 | 0 | 0 | 0 | True | 0 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | random_fill_B1000 | 52 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | random_fill_B10000 | 107 | 0 | 0 | 0 | True | 51 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | random_fill_B2500 | 66 | 0 | 0 | 0 | True | 51 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | random_fill_B5000 | 89 | 0 | 0 | 0 | True | 21 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | ucb_B1000 | 72 | 0 | 0 | 0 | True | 24 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | ucb_B10000 | 93 | 0 | 0 | 0 | True | 18 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | ucb_B2500 | 80 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | ucb_B5000 | 95 | 0 | 0 | 0 | True | 12 | 0 | KHÔNG | ok | ok | NA |
| pilot P7 | t04-s2 | workflow_reproduced | 71 | 0 | 0 | 0 | True | 27 | 0 | KHÔNG | ok | ok | NA |
