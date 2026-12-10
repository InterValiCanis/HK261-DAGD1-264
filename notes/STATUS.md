# STATUS (ghi de moi buoc) — cap nhat 11/12/2026 ~01:40 (gio VN) boi Claude chat (lam truc tiep tren file)

HEAD: d970cb2 (range-v2). CHUA COMMIT: toan bo Prompt 3 dang nam trong cay lam viec.
Test tang nhanh (VM Linux cua Claude, pytest 9.1.1 thuan Python, khong xdist): 583 passed, 3 skipped, 15 deselected, ~58 s.
CHUA chay: test docker/slow (tang 3) va component_check — can Windows + Docker.

## Prompt 3 — trang thai
- A (GT doc lap cong cu): XONG code. Bo sinh GT KHONG doc fp_adjudication.yaml (chi con kiem hoi quy). Nguon moi
  `privileged_fs`: diem vao PHP nhom (a) tu range/catalog/gt/privileged_php.yaml (sinh boi scripts/gt_php_enum.py,
  gan digest image; lech digest -> loi). Ung vien oracle them 127 (WP) / 4 (pma) / 2 (adminer) moi origin chinh.
  Test: tests/test_privileged_php.py (+3), test_gt_schema cap nhat.
- B (origin bi danh): XONG. routes.routing_table(m) (DNS + direct + khoi server mac dinh nginx theo thu tu cau hinh)
  luu vao gt["routing"]; routes.alias_of(); score.origin_rule(): alias_origin / verified_unlisted trung tinh, khong
  bao gio cong TP. Test: tests/test_origin_rules.py (5).
- C (bo phan loai `/` cuoi + anh em theo chuoi): code + test co san (VS Code); da ghi hang so + chi phi vao
  range/catalog/library_changelog.md (khoa tu commit nay).
- D (ngay seed WP co dinh 2025-01-15): XONG (VS Code), test tests/test_lf_seed_dates.py.
- E (hash khong phu thuoc xuong dong): XONG (VS Code). Bang chung: chi source_sha256 doi; sha256 cua wordlist da cat
  KHONG doi; allowlist Nuclei cung tap/cung thu tu, chi truong sha256 doi -> KHONG co \r lot vao request vong 0.
- F (tinh lai offline vong 0): XONG — scripts/p4_recompute_a2.py -> exports/p4/diag/recompute_a2.{json,md}.
  Macro (GT0 -> d970cb2 -> A' duoi..tren): t01-s1 .672/.672/.668; t01-s2 .758/.766/.757; t02-s1 .619/.703/.665..676;
  t02-s2 .843/.913/.879..893; t03-s1 .791/.793/.784; t03-s2 .734/.743/.730; t04-s1 .838/.878/.852..861;
  t04-s2 .823/.867/.837..844. (Van la thu vien VONG 0; so chinh xac cua diem vao PHP can oracle o hieu chuan.)
- Sua nho: test_rate_check::test_batch_waits_for_ram_not_skip -> skipif khong phai Windows (goi ctypes.windll).

## B: SUA DO TOC DO (11/12/2026) — XONG
**HASH_B = e9e0585d421c18c9daa647e7bfc4efc0f350de54** (range-v2, da push): fix(range-v2): clock-step-corrected network rate check and ISN-based SYN dedup
- ratecheck: hieu chinh buoc nhay dong ho CACH 2 (offset cua mau '# clk' sao cho mono cua goi nam giua 2 mau) +
  clock_steps (|delta| >= 50 ms); SYN phat lai = trung (dst, dport, sport, ISN); log cu khong ISN: trung trong <= 3 s.
- bridge_sniffer: '# clk <wall> <mono>' moi 100 ms; ISN o CUOI dong S (cac truong cu giu nguyen).
- run_manifest: clock_steps + footprint_valid (rate_net + top-level); p4_report: muc "Dau vet theo run" (co buoc nhay ->
  dau vet KHONG HOP LE, recall/tran hop le). runner.measure dem SYN qua RC.parse (cung quy tac).
- Test offline tests/test_clock_rate.py (6): buoc -1.7 s o 7 vi tri giua 2 mau clk -> cach 2 = 40 moi vi tri, kernel tho
  > 41, cach 1 > 41 moi khi >= 2 goi giua buoc va mau ke tiep (sai co he thong); ISN: cong dung lai sau 9.2 s -> 2,
  phat lai cung ISN -> 1; log cu: 9.2 s -> 2, <= 3 s -> 1; manifest/bao cao danh dau dau vet khong hop le.
- Test sniffer that, chay RIENG 6 lan: 6/6 DAT -> bo flaky_quarantine.
| lan | syn | mx hieu chinh | mx tho | clock_steps (ms) |
|---|---|---|---|---|
| 1 | 400 | 40 | 70 | -199.0, -1297.9 |
| 2 | 400 | 40 | 40 | - |
| 3 | 400 | 41 | 88 | -453.5, -1284.3 |
| 4 | 400 | 40 | 40 | - |
| 5 | 400 | 40 | 40 | - |
| 6 | 400 | 40 | 71 | -434.3, -1283.1 |
- Tang 2 truoc commit: `pytest -q -n auto` 599 passed, 1 skipped (40.2 s). Test docker lien quan (sniffer): 6 lan rieng.

## HASH_A (11/12/2026) — VM CHECKOUT COMMIT NAY
**HASH_A = 4130f10c7bd652e5f10dd43928d5bd7d3df9f72e** (range-v2, da push; thay f2032f2).
- 4130f10 test(range-v2): track telemetry log fixtures excluded by *.log  [.gitignore `!tests/fixtures/*.log` + 4 fixture]
  Worktree SACH tai 4130f10 (fixture checkout CRLF): `pytest -q -n auto` 593 passed, 1 skipped, 0 failed (38.5 s).
- 50af55d fix(range-v2): GT from privileged enumeration (not tool output), neutral verified-unlisted and alias origins,
  slash and string-sibling calibration, fixed seed dates, LF-stable hashes  [Prompt 3 + CLAUDE.md + notes + pytest.ini]
- f2032f2 feat(range-v2): policy framework and locked baseline spec (12 policies, LOTO dev tables)
- Tang 3 truoc commit (Windows): `pytest -q -m "not flaky_quarantine"` 607 passed, 1 skipped, 1 deselected (201.7 s);
  component_check: juice/ghost/wordpress/oracle deu dat (17/61/27/117 s). Test sniffer cach ly: xem muc dong ho.
- Kiem sau (a) tren worktree SACH tai 50af55d (khong co runner.py moi): 582 passed, 3 FAILED - tests/test_canonical_
  telemetry.py (zeek_http_dns, zeek_notice, modsec_audit): FileNotFound tests/fixtures/*.log. LOI CO SAN: .gitignore
  `*.log` -> fixture .log chua tung duoc commit -> MOI checkout sach (ca 3 VM) truot 3 test nay. DA SUA o 4130f10.
- Thay doi do toc do (B) chua xong: git stash "clk-lines (B, chua xong)" da pop lai; khoi RATE_EVLOG_DIR dat lai.

## TANG 3 (Windows, Claude Code VS Code, 11/12/2026) — TRUOT -> DUNG, CHUA COMMIT
- Lenh: `pytest -q -m ""` (gom docker, slow, serial, flaky_quarantine) tren cay lam viec HEAD d970cb2 + Prompt 3.
- Ket qua: 599 passed, 1 skipped, **1 failed**, 194.6 s.
- Truot: `tests/test_rate_check.py::test_sniffer_kernel_ts_worker_replay_r40_every_window_at_most_41`
  `assert 55 <= 41` tai dong 215 (`mx <= 41`, cua so truot 1 s do BOI SNIFFER, dau thoi gian kernel). Dong 209
  (phia client: `res["sent"] == n and res["rate"]["max_1s"] <= 41`) DA QUA -> worker tu do <= 41/s nhung PHIA MANG
  thay toi 55 ket noi trong 1 cua so 1 s.
- Lich su: test nay da trut 2 lan truoc (luot toan bo tuan tu 324 s; phien truoc khi may tai nang), DAT khi chay rieng
  (18 s); da cach ly `flaky_quarantine` voi ly do "chua xac dinh". Lan nay co so do: 55 > 41 la vi pham THAT cua quy
  tac R (CLAUDE.md #10: <= 41 / cua so 1 s theo dau thoi gian kernel), khong chi la loi do.
- Gia thuyet (CHUA kiem, khong tu sua): duoi tai, worker gui dung nhip o tang ung dung nhung goi SYN bi don lai (lich
  CPU / ngan xep mang Docker Desktop VM) roi phat ra thanh cum -> kernel cua may do thay cum. Neu dung, rate o lab that
  cung co the vuot 41 khi may tai nang (anh huong M4/hop le run).
- KHONG chay component_check, KHONG commit, KHONG sua ngoai loi nay (theo lenh). Can quyet dinh: (a) dieu tra nguyen
  nhan bang kiem thanh phan rieng (ghi dau thoi gian worker vs kernel cho tung request, lap lai duoi tai co kiem soat);
  (b) xem lai tieu chi (do phia mang vs phia client) - la dinh nghia DA KHOA (#6), can prompt.

## TEST SNIFFER CHAY RIENG 3 LAN (11/12/2026, may chi chay test nay) — CO LAN > 41 -> DUNG
Lenh: `pytest -q -m "" tests/test_rate_check.py::test_sniffer_kernel_ts_worker_replay_r40_every_window_at_most_41 -s`
| lan | mx (cua so truot 1 s, dau thoi gian kernel) | dem theo giay (sniffer) | ket qua | thoi gian |
|---|---|---|---|---|
| 1 | **92** | 31, 39, 39, 39, 39, **79, 65**, 40, 29 (9 giay cho 400 request) | TRUOT | 18.1 s |
| 2 | 40 | 35, 39, 39, 39, 39, 39, 39, 38, 39, 39, 15 | dat | 15.8 s |
| 3 | 40 | 34, 39, 39, 39, 40, 39, 40, 40, 39, 39, 12 | dat | 17.2 s |
- Lan 1 vuot ngay ca khi chay rieng: giay 6-7 co 79 + 65 (= 2 giay ~ 3.6 giay luu luong bi don), tong 400 SYN gon vao 9
  giay thay vi ~10 -> cum o phia mang du phia client <= 41 (dong 209 qua). Lan 1 la lan DAU sau mot quang nghi (khong
  co gi khac chay) - co the lien quan khoi dong lanh may ao Docker / container moi, CHUA kiem.
- Theo lenh: DUNG. Khong sua marker/docstring/pytest.ini, khong chay tang 3 phan con lai, khong component_check,
  khong commit. Cay lam viec giu nguyen (Prompt 3 + khung chinh sach chua commit).

## KIEM THANH PHAN DONG HO (11/12/2026 ~01:18-01:31) — KHONG XAC NHAN theo luat da khai -> DUNG
Thay doi (CHUA commit, theo buoc 1 cua prompt): scripts/bridge_sniffer.py ghi "# clk <wall> <mono>" moi 100 ms (dong S
giu nguyen); tests/test_rate_check.py giu ev.log/res.json khi dat RATE_EVLOG_DIR. Log: scratchpad clk/ (khong commit).
| lan | luc | ket qua | SYN (go trung) | mx kernel | mx hieu chinh (mau clk truoc) | mx hieu chinh (offset dat theo khoang mono) | buoc nhay offset lon nhat | so buoc >= 50 ms | buoc so voi dau cum |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 01:18:10 | TRUOT | 401 | **87** | 43 | **40** | -1251 ms (truoc do -453 ms; tong ~-1.70 s) | 2 | -0.20 s |
| 2 | 01:18:27 | dat | 401 | 40 | 40 | 40 | 0 | 0 | - |
| 3 | 01:18:44 | dat | 401 | 40 | 40 | 40 | 0 | 0 | - |
| 4 | 01:19:01 | TRUOT | 401 | **57** | 45 | **40** | -1356 ms (truoc do -469 ms; tong ~-1.83 s) | 2 | -0.30 s |
| 5 | 01:19:17 | dat | 401 | 40 | 40 | 40 | 0 | 0 | - |
| 6 (sau >= 10 phut ranh) | 01:30:44 | **TRUOT** | **394** (401 dong S tho) | 40 | 40 | 40 | 0 | 0 | - |
- Lan 1, 4: dong ho THUC lui ~1.7-1.8 s (2 buoc), mono deu, goi van cach 25 ms -> cum 79/65 la ao anh do. Gan offset
  theo mau clk TRUOC goi -> 43/45 (vai goi nam giua buoc nhay va mau clk ke tiep <= 100 ms dung offset cu); dat offset
  sao cho mono cua goi nam trong [mono mau truoc, mono mau sau] -> 40. Ca hai cach deu ghi o day (cach 2 chon SAU khi
  thay so - can SV duyet).
- dmesg may ao Docker (clocksource hyperv_clocksource_tsc_page): "systemd-journald: Time jumped backwards" ~ MOI 28 s
  (80084, 80114, ..., 80684.5, 80684.7 = lan 1; 80741.3 = lan 4) -> dong bo gio Hyper-V/WSL2 dinh ky; test ~10 s trung
  1 buoc voi xac suat ~1/3 (khop 2/5).
- Lan 6 TRUOT VI LY DO KHAC (khong co buoc nhay): worker sent 400, max_1s 40; sniffer co 401 dong S nhung 7 cap
  (dich, cong, cong nguon) LAP LAI sau ~9.2 s (cong nguon tam thoi duoc dung lai) -> ratecheck.parse gop nhu SYN phat
  lai -> 394 != 400 (assert len(ev["S"]) == n). Loi dem cua parse (gop theo 4-tuple ca run, khong gioi han thoi gian),
  KHONG phai loi dong ho. Anh huong lab: dem thieu ket noi khi cong nguon lap lai trong run -> do toc do phia mang co
  the THAP hon thuc (it), can sua rieng (gioi han gop retransmit trong ~3 s / theo ISN).
- Luat da khai: "XAC NHAN neu MOI lan truot deu trung buoc nhay offset >= 50 ms va mx hieu chinh <= 41". Lan 6 truot
  khong co buoc nhay -> KHONG XAC NHAN -> DUNG: chua cai hieu chinh offset, chua clock_steps, chua tang 3 phan con lai,
  chua component_check, chua commit.
- De xuat cho SV quyet: (1) chap nhan gia thuyet dong ho cho lan 1/4 (bang chung dmesg + offset) VA sua rieng loi gop
  4-tuple cua ratecheck.parse (lan 6) - moi sua co test offline; (2) phuong phap dat offset (theo khoang mono) can duyet.

## VIEC CON LAI TRUOC KHI 3 MAY CHECKOUT (can Windows + Docker -> Claude Code VS Code)
1. Tang 3: pytest -q -m "" (gom docker, slow) + python scripts/component_check.py.
2. Commit MOT DONG (khong ghi cong AI), push range-v2:
   "fix(range-v2): GT from privileged enumeration (not tool output), neutral verified-unlisted and alias origins, slash and string-sibling calibration, fixed seed dates, LF-stable hashes"
   (gom ca CLAUDE.md + notes/handoff/ + notes/STATUS.md). Bao hash.
3. Sau do: bootstrap 3 may -> hieu chuan -> do tran vong 1 (Azure t04 truoc).

## BASELINE (cap nhat ~02:10)
- Dac ta khoa: notes/baselines_spec.md (12 chinh sach, LOTO cho bang dev, bat bien theo cau tao).
- DA CAI (offline, test xanh): src/reconf/lib/policies.py + runner.run_chooser / run_policy(order=...):
  passive_only, workflow_reproduced (thu tu), random_fill, greedy_static, eps_greedy, ucb, linucb_cost_only, Subset (dp).
  tests/test_policies.py (8). Tang nhanh toan bo: 591 passed.
- scripts/p7_policy_tables.py -> exports/p7/policy_tables.json (thu tren log vong 0; chay lai tren vong 1).
- CHUA: runner lab cho chinh sach o muc B (scripts/p7_run.py hoac che do moi trong p4_run) - can Docker -> Claude Code.
- Ghi nhan (khong doi luoi da khoa): tren vong 0, DP phan tich (lac quan) dat macro 0,57-0,78 o B = 1000 (tran 0,67-0,84)
  -> nguy co khoang cach thich nghi nho; xem lai voi so vong 1 (lien quan moc G1).

## DANG CHO QUYET DINH (SV)
- Pham vi baseline cua pilot GD1 (12 hay tap cot loi) - code chinh sach 12/12 da co khung; con runner lab.
