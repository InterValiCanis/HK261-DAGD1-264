# 34b trên dữ liệu vòng 2 — trạng thái bằng chứng (bổ sung sau pilot; luật notes/rules_34b_34d.md)

OFFLINE, không chạy lab. Run trần vòng 2 (thư viện đầy đủ). Hàm evidence_states + bộ chấm GT v3 dùng chung với pilot (mục 13 của exports/p7/pilot_summary.md). conflicting theo GIÁ TRỊ: NA (log không giữ thuộc tính theo từng lần quan sát); conflicting/stale theo mã phản hồi HTTP (access log proxy). Không có log proxy -> NA.

## vòng 2 (log gốc)

| biến thể | máy | log proxy | observed n (P) | inferred n (P) | conflicting n (P) | stale n (P) |
|---|---|---|---|---|---|---|
| t01-s1 | may-nha | results_branch | 8392 (0.007) | 13 (0.923) | 3 (0.667) | 0 (NA) |
| t01-s2 | azure | local | 16478 (0.003) | 15 (0.867) | 51 (0.333) | 29 (0.038) |
| t02-s1 | azure | local | 2347 (0.652) | 11 (0.727) | 177 (0.463) | 318 (0.004) |
| t02-s2 | azure | local | 36751 (0.021) | 13 (0.846) | 536 (0.21) | 21 (0.842) |
| t03-s1 | azure | local | 24919 (0.001) | 13 (0.846) | 2 (0.0) | 0 (NA) |
| t03-s2 | may-nha | results_branch | 429 (0.154) | 11 (0.909) | 1 (0.0) | 3 (0.333) |
| t04-s1 | may-nha | results_branch | 3695 (0.019) | 14 (0.857) | 15970 (0.001) | 445 (0.033) |
| t04-s2 | may-nha | results_branch | 4414 (0.504) | 14 (0.786) | 646 (0.263) | 207 (0.103) |
| **tổng** | | | 97425 (0.029) | 104 (0.846) | 17386 (0.018) | 1023 (0.056) |

## vòng 2 — chạy lại AIMD 429 (t03)

| biến thể | máy | log proxy | observed n (P) | inferred n (P) | conflicting n (P) | stale n (P) |
|---|---|---|---|---|---|---|
| t03-s1 | azure | local | 24707 (0.003) | 13 (0.846) | 5 (0.4) | 0 (NA) |
| t03-s2 | may-nha | results_branch | 8625 (0.015) | 14 (0.714) | 98 (0.296) | 0 (NA) |
| **tổng** | | | 33332 (0.006) | 27 (0.778) | 103 (0.301) | 0 (NA) |

