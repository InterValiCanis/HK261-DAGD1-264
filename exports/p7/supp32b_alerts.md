# TASK 36(g) — cảnh báo Suricata/Zeek của 24 run 32b (bộ đếm chung pilot)

> phân tích sau phản biện (đã xem dữ liệu) — TASK 36(g)

Run: 24; tổng Suricata khớp `sensor_alerts_policy` của run: 24/24. Giá trị: trung vị [Q1–Q3] theo 8 biến thể; tại B = cắt tiền tố theo luật Gateway (prefix_k), như pilot.

| profile | B | Suricata tổng | RANGE | ET/GPL | Zeek notice | NA (tổng/range/etgpl/zeek) |
|---|---|---|---|---|---|---|
| fixed_low | 1000 | 969.5 [283.5–1043.75] | 961.5 [280.5–1031.25] | 8 [3–8] | 0 [0–0] | 0/0/0/0 |
| fixed_low | 2500 | 2122 [951–2451.75] | 1905 [944.25–2375.25] | 16.5 [6.75–56] | 0 [0–0] | 0/0/0/0 |
| fixed_low | 5000 | 2315 [1046.25–2849] | 1906.5 [944.25–2379.75] | 211 [102–271.25] | 0 [0–0] | 0/0/0/0 |
| fixed_low | 10000 | 2315 [1046.25–2880.75] | 1906.5 [944.25–2379.75] | 269 [102–465] | 0 [0–0] | 0/0/0/0 |
| fixed_default | 1000 | 157.5 [109.25–572.75] | 105 [87.75–547.5] | 28 [14–42.5] | 0 [0–0] | 0/0/0/0 |
| fixed_default | 2500 | 157.5 [109.25–587] | 105 [87.75–559.5] | 28 [14–44.75] | 0 [0–0] | 0/0/0/0 |
| fixed_default | 5000 | 157.5 [109.25–587] | 105 [87.75–559.5] | 28 [14–44.75] | 0 [0–0] | 0/0/0/0 |
| fixed_default | 10000 | 284 [147–1222.25] | 243 [101.25–1163.25] | 37 [30.5–53.75] | 0 [0–0] | 0/0/0/0 |
| fixed_aggressive | 1000 | 0 [0–0] | 0 [0–0] | 0 [0–0] | 0 [0–0] | 2/0/2/0 |
| fixed_aggressive | 2500 | 0 [0–0] | 0 [0–0] | 0 [0–0] | 0 [0–0] | 2/0/2/0 |
| fixed_aggressive | 5000 | 815.5 [173.5–4798] | 790.5 [148.5–4789.5] | 25 [19.5–25] | 1 [0.75–1] | 2/2/0/0 |
| fixed_aggressive | 10000 | 679 [532.25–3327.25] | 615 [473.25–3261.75] | 49.5 [43–68.5] | 1 [1–1] | 0/0/0/0 |

Archive (sha256):

- azure: `D:/lab-cache/archive/supp32b_builds_azure_20261214.tar.zst` d8354676b47f14540806d7a7a4cc6519810656208a0e1dac4817c3b67a7b2e26
- azure2: `D:/lab-cache/archive/supp32b_builds_azure2_20261214.tar.zst` fd027c0e26fcb99bed8fedf61f22a78e046ebc553739cebaccc32743bea9fb48
- azure3: `D:/lab-cache/archive/supp32b_builds_azure3_20261214.tar.zst` 8dddb4410ddffe815ae4673bb654a6de6d724d4e6170306487a6e2481d3a4331
