# KPI tái lập (TASK 30e)

Commit range-v2: `71eea26b773c3ed36dcd07bf837624821b81ce10`; commit thư viện (round2-prep, pilot): `8c5fa251fdbc3548512932733d13bc0e8c313139`. Image ghim theo digest; image tự build (minio, petclinic, caddy-ratelimit) là digest OCI index trên kho containerd — phân phối bản gốc qua scripts/export_canon_images.py (không tái lập bit-cho-bit bằng build lại).

**Thí nghiệm GĐ1 có script + cấu hình trong repo: 12/12 = 100.0%**.

## Image (digest)

| vai trò | image@digest | ghim tại |
|---|---|---|
| adapter cũ (baseline v1) | `projectdiscovery/dnsx@sha256:8fced0bedf3655e06c9f1805f6277d60d4988a4b13209e24b3d7cde7baa656ec` | src/reconf/actions/passive_dns.py |
| adapter cũ (baseline v1) | `projectdiscovery/httpx@sha256:f8275a7c6aaec187249df9eaf4ad9196f4677adfc6a51a47b4aaa1d4db4f8ffc` | src/reconf/actions/http_probe.py |
| adapter cũ (baseline v1) | `projectdiscovery/naabu@sha256:67c120a669954b768354197fc04328e08027898dc821bc8f276b3e26cd21f6aa` | src/reconf/actions/naabu.py |
| cảm biến/hạ tầng | `coredns/coredns@sha256:9caabbf6238b189a65d0d6e6ac138de60d6a1c419e5a341fbbb7c78382559c6e` | range/gen/compose.py |
| cảm biến/hạ tầng | `httpd@sha256:070da7661f0be8a05430b2c125c0cde9e53176b4048c813024021969a0e3893c` | range/gen/compose.py |
| cảm biến/hạ tầng | `jasonish/suricata@sha256:b76d6bc42a572757d01b9289f1da250c6414ae69183505f694f75cd14025129f` | range/gen/compose.py |
| cảm biến/hạ tầng | `owasp/modsecurity-crs@sha256:e387db49158de654328b5cc5eff9588ff03131d9b081ddfae29a953ecf92b66a` | range/gen/compose.py |
| cảm biến/hạ tầng | `zeek/zeek@sha256:0e2627b9cdad9a3c6f130f67693f79da822cfff61d7c995b575d104454f0f070` | range/gen/compose.py |
| mục tiêu | `adminer@sha256:2bfb3d6874046c6323f853a22c4bd744ac707219636074fb9f2e042b9668a370` | range/catalog.yaml |
| mục tiêu | `bkimminich/juice-shop@sha256:bf5cb00387fe6dee800d8171cd99ede78a9096d59aa88875d39ad48e9558148f` | range/catalog.yaml |
| mục tiêu | `caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b` | range/catalog.yaml |
| mục tiêu | `ghost@sha256:f95d7870fe68a6f3724f63d54358323501e0a733b408b6980d354025dfe5fff3` | range/catalog.yaml |
| mục tiêu | `gitea/gitea@sha256:87a67ee09d3ae0d1df5fda5dcda3e2a1f9236a45b0a59025d6e00e46adc43bef` | range/catalog.yaml |
| mục tiêu | `grafana/grafana-oss@sha256:5dad0df181cb644a14e13617b913b261a54f7d4fd4510721dba420929f35bea2` | range/catalog.yaml |
| mục tiêu | `mariadb@sha256:221c31c85c2243416cd7067326bc803694243bcf1d1edd3e655bee3e3124a476` | range/catalog.yaml |
| mục tiêu | `mysql@sha256:7dcddc01f13bab2f15cde676d44d01f61fc9f99fe7785e86196dfc07d358ae2b` | range/catalog.yaml |
| mục tiêu | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | range/catalog.yaml, range/gen/compose.py |
| mục tiêu | `owasp/modsecurity-crs@sha256:7698c48a41a43138ae317feeec964d1515b861cc1d9e50617bc1cdfe9f314e1d` | range/catalog.yaml, range/gen/compose.py |
| mục tiêu | `phpmyadmin@sha256:fdc649bd0f1aeef696807e6fe26fb727ccb82aea8505cf2740719b0132ab4fcd` | range/catalog.yaml |
| mục tiêu | `prom/prometheus@sha256:e04987641b57704f408e31f6373ba4138ecf27cb4a165d24aabb6c38fddd0f06` | range/catalog.yaml |
| mục tiêu | `range/caddy-ratelimit@sha256:2ff51005598349e62ae9e411f6a4e2f4f296926270e65da3fb1df82c64ee7b7a` | range/catalog.yaml |
| mục tiêu | `range/minio@sha256:39b48eb4bec59bc5c96699166c063b3e271a1470bda7b8ae224c41324ba9c923` | range/catalog.yaml |
| mục tiêu | `range/petclinic@sha256:41c03b678aaae26d04915d6094c58a4d56c0a85fad41cacc21644a6904af9801` | range/catalog.yaml |
| mục tiêu | `swaggerapi/petstore3@sha256:7013040e865d642be5ddafd113116710acdb16addb0c4c59d29f0a6d68d2aa93` | range/catalog.yaml |
| mục tiêu | `traefik@sha256:e7db1d52872c35deece0a5094549bd49ff8f63f940b88b92b9fc6a48a80c729a` | range/catalog.yaml |
| mục tiêu | `wordpress@sha256:06b0e31efc424ad870f9c536eb9cf9f10073d854ef8fa7f33d3702d340218df8` | range/catalog.yaml |
| mục tiêu | `wordpress@sha256:5d2c212561c4b5442ebc4d98933a9cbadcf3dee8888ed3fd9ed44667c27cc905` | range/catalog.yaml |
| worker/Nuclei/oracle | `projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb` | src/reconf/actions/nuclei.py, src/reconf/lib/runner.py |
| worker/Nuclei/oracle | `python@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612` | scripts/gt_oracle.py, src/reconf/lib/runner.py |

## Phiên bản công cụ (đo trong image đã ghim, --network none)

| công cụ | phiên bản | nguồn |
|---|---|---|
| nuclei (engine) | v3.11.1 | docker run --network none projectdiscovery/nuclei@sha256:582d55… -version -duc (Azure, 13/12) |
| nuclei-templates | v10.5.4 @ e7a2f7f0267cc447568b0463bf398a85685e6793 | src/reconf/lib/resources.py + exports/p4/nuclei_allowlist.json |
| Python (image worker/oracle) | 3.12.16 | docker run --network none python@sha256:f78d4a… python --version |
| attack_worker (HTTP/DNS/cổng, thay ffuf/naabu/httpx trong thư viện v2) | mã trong repo, băm vào library_config.code_sha256 | scripts/attack_worker.py + src/reconf/lib/library.py |
| Suricata | 7.0.7 RELEASE | docker run --network none --entrypoint suricata jasonish/suricata@sha256:b76d6b… -V |
| Zeek | 6.0.4 | docker run --network none --entrypoint zeek zeek/zeek@sha256:0e2627… --version |
| CoreDNS | 1.11.3 (tag nguồn) | range/gen/TOOLS.md (image không có shell để in phiên bản) |
| naabu / httpx / dnsx | ghim digest (tag latest lúc ghim) | chỉ adapter baseline v1 (range/gen/TOOLS.md); thư viện v2 không dùng |
| Docker Engine | 27.5.1 (máy nhà, Docker Desktop) / 29.10.1 (Azure) | docker version |

## Ruleset / template

- Nuclei templates: https://github.com/projectdiscovery/nuclei-templates tag v10.5.4 commit `e7a2f7f0267cc447568b0463bf398a85685e6793`; luật chọn: http, severity=info, tag tech|exposure, khong tag cam, dem duoc request; allowlist exports/p4/nuclei_allowlist.json sha256(LF) `e4a3202cb69ac0dfd782affc408f2c0de7c6f445f529189505cc3cd03a6bd3ed`, nhóm {'tech': 3, 'exposure': 3}.
- Suricata ET Open: range/rules/et-open/emerging.rules.tar.gz sha256 `314652ab080d3116c87dabbc68bf31f716b28add6377b8fb09e79cbfe62e442c`.
- CRS: range/rules/crs/crs-4.30.0-paranoia.json `d5ed40102e0eea0896323f98f043dfaaa4d8f70a1eb93e54e44d6938fb73d159`; BLOCKING_PARANOIA=1, DETECTION_PARANOIA=2 (range/gen/TOOLS.md).
- Zeek: image zeek/zeek 6.0.4 (policy/misc/scan.zeek; range/catalog/defense_changelog.md).

## Wordlist (sha256 nội dung LF)

SecLists https://github.com/danielmiessler/SecLists @ `d768eca266c5332ba677e03db1a7f4b41e4e1eb4`; manifest exports/p4/wordlists.json sha256(LF) `d076733d83257d3696c8c7b9020799b63cb7295415168c8a3f9003873ec31651`.

| id | nguồn SecLists | số dòng | sha256 |
|---|---|---|---|
| dns_small | Discovery/DNS/subdomains-top1million-5000.txt | 100 | `887314f68ac2343d420f94bc97bbef173e089d3215fd5c07a53482703298b930` |
| dns_large | Discovery/DNS/subdomains-top1million-5000.txt | 2000 | `2756c3947211b80c4bb570819f4eacb86836c0734a911aaa771e29bd3186f40c` |
| vhost | Discovery/DNS/subdomains-top1million-5000.txt | 100 | `887314f68ac2343d420f94bc97bbef173e089d3215fd5c07a53482703298b930` |
| ports_top1000 | Discovery/Infrastructure/nmap-ports-top1000.txt | 1000 | `9b90258e931a697e2a5f7d037e22a9c701e601be68fab4c4b3d944e6441409f2` |
| cd_generic | Discovery/Web-Content/common.txt | 4748 | `4a4e0fb50a7e70f381aadca77e1669753104db6ef2aebcefc13471bd069fd5c4` |
| cd_api | Discovery/Web-Content/api/api-endpoints.txt | 295 | `95ae01e0e8e1948764e755be0298583db259c708044eac5ebafa56401c2000db` |
| cd_admin | Discovery/Web-Content/File-Extensions-Universal-SVNDigger-Project/context/admin.txt | 413 | `7ec7c47981af3b972155db47175c202d0521392f7a6d951f685176d7a1f72e46` |
| cd_backup_config | Discovery/Web-Content/quickhits.txt | 2568 | `883592f7607fca814926275c346325c09be7202f06f2851e0c62fa614e9f3f9c` |
| tech_wordpress | Discovery/Web-Content/CMS/wordpress.fuzz.txt | 1578 | `2ba18a0f951ea1619c333fa22310c024a7347f7b72daaf9907576bb813add168` |
| tech_php | Discovery/Web-Content/Programming-Language-Specific/Common-PHP-Filenames.txt | 1000 | `0152fd1085c1d41ff1dca57d5c328655b4aec6e1eb1d3db6808cfd9d08816cdc` |
| tech_go | Discovery/Web-Content/Programming-Language-Specific/golang.txt | 206 | `47df91e01d852aa1a1377d313fc214d85844104bf90f580386a29fa45f0e00d2` |
| tech_node | Discovery/Web-Content/common-api-endpoints-mazen160.txt | 174 | `b4885b363d263dc2d5eee4c3f9e875147e24accbe9b78c8d9cdde7ed139e736b` |

| file trong repo | sha256 (LF) |
|---|---|
| range/wordlists/content_discovery.txt | `037ec5e76ceb77819b440fe80639801e782d683931a4ff53c087a8c189c4601d` |
| range/wordlists/content_discovery_ext.txt | `66d412477bf950f271ca84eb458e126f2174121e60e32b6414cac2d1c363ed9d` |
| range/wordlists/dns.txt | `3de0bf47b01d8a44c2a1f3c0f615a3635122d56241052f777690cf1d3d4d2a53` |
| range/wordlists/dns_common.txt | `2919cc9324d82ea4a26d5ee8b33f8ddafe63c2b9d259b0e82169373c724b82f4` |

## GT v3 dùng để chấm

Không theo dõi trên range-v2; bản gốc trên nhánh kết quả — đối chiếu sha256:

| biến thể | file | sha256 | nhánh | khớp |
|---|---|---|---|---|
| t01-s1 | exports/gt_v3/may-nha/t01-s1/run1/gt_v3_final.json | `d05329186edd6e6d…` | results/may-nha-gt3-20261211 | có |
| t01-s2 | exports/gt_v3/may-nha/t01-s2/run1/gt_v3_final.json | `d656cb81f8a0c106…` | results/may-nha-gt3-20261211 | có |
| t02-s1 | exports/gt_v3/may-nha/t02-s1/run1/gt_v3_final.json | `8bdb41348a74844c…` | results/may-nha-gt3-20261211 | có |
| t02-s2 | exports/gt_v3/may-nha/t02-s2/run1/gt_v3_final.json | `194ce5d674ec0329…` | results/may-nha-gt3-20261211 | có |
| t03-s1 | exports/gt_v3/may-nha/t03-s1/run1/gt_v3_final.json | `62bf69af28ea416e…` | results/may-nha-gt3-20261211 | có |
| t03-s2 | exports/gt_v3/may-nha/t03-s2/run1/gt_v3_final.json | `6cf130105321f707…` | results/may-nha-gt3-20261211 | có |
| t04-s1 | exports/gt_v3/may-nha/t04-s1/run1/gt_v3_final.json | `c1e7600775f442c0…` | results/may-nha-gt3-20261211 | có |
| t04-s2 | exports/gt_v3/may-nha/t04-s2/run1/gt_v3_final.json | `ba984538c8d2b22e…` | results/may-nha-gt3-20261211 | có |

## Python

Host: Python 3.12.7 (máy nhà); worker chạy trong image python ghim (phiên bản trong bảng công cụ), chỉ dùng thư viện chuẩn. range/gen/requirements.txt: PyYAML>=6.0. Phân tích offline (30b, hình 30a): venv riêng scipy/numpy/matplotlib/zstandard.

- pytest: pytest==9.2.0
- pyyaml: PyYAML==6.0.3

Toàn bộ pip freeze máy nhà: exports/kpi/pip_freeze_may-nha.txt (116 gói).

## Thí nghiệm GĐ1 → script + cấu hình

| thí nghiệm | nhánh | script | cấu hình | đủ |
|---|---|---|---|---|
| EV4 độ phủ thư viện (vòng 2) + EV5 chi phí | range-v2 | scripts/p4_run.py, scripts/p4_round2_summary.py | range/catalog.yaml, range/templates, exports/p4/wordlists.json, exports/p4/nuclei_allowlist.json, range/catalog/library_changelog.md | có |
| EV4 chạy lại t03 sau AIMD (TASK 28) | round2-prep | scripts/p4_run.py, scripts/run_queue.py | range/catalog/library_changelog.md | có |
| EV6 phòng thủ có trạng thái | range-v2 | scripts/ev6_run.py, scripts/ev6_component.py | range/catalog/defense_changelog.md | có |
| EV7 6 topology / held-out smoke | range-v2 | scripts/p6_heldout_smoke.py, range/gen/v2/generate.py | range/templates, range/catalog_heldout.yaml | có |
| EV8 biến thể theo hạt giống | range-v2 | scripts/ev8_seeds.py | range/templates | có |
| Hiệu chuẩn 3 máy (t01-s1) | range-v2 | scripts/calibrate.py, scripts/compare_runs.py | notes/multi_machine.md | có |
| GT v3 | range-v2 | scripts/gt_v3_build.py, scripts/gt_v3_apply.py, scripts/gt_v3_21d.py | notes/gt_v3_spec.md, range/catalog/gt/v3_params.yaml | có |
| Pilot P7 (12 baseline × 4 B × 8 biến thể) | round2-prep | scripts/p7_run.py, scripts/run_queue.py, scripts/shard_jobs.py, scripts/p7_policy_tables.py | exports/p7/policy_tables.json, notes/baselines_spec.md | có |
| Bảng 429 / mục bỏ sót vòng 2 | range-v2 | scripts/p4_round2_429.py, scripts/p4_round2_missed.py | — | có |
| Cận trên U*(B) (30b) | range-v2 | scripts/p7_ustar.py | — | có |
| KPI lineage / an toàn / tái lập (30c–30e) | range-v2 | scripts/kpi_lineage.py, scripts/kpi_safety.py, scripts/kpi_repro.py | — | có |
| Canary + capability | range-v2 | scripts/canary_check.py | exports/p4/diag/canary_check.json | có |

Ghi chú: thư mục queues/ (gitignore) được sinh từ scripts/shard_jobs.py (plan pilot2); 24 job t04-s1 chuyển từ máy nhà sang Azure (13/12) ghi trong exports/queue/pilot2/may-nha.withdrawn.json và hàng pilot2x — đóng gói vào results/*-pilot-*. Hàng đợi chạy lại t03 (TASK 28) là hàng tay: mỗi job = p4_run.py t03:N, lệnh và commit ghi trong run_manifest của results/*-round2-429-*.

## Lệnh tái tạo bảng/hình chính

| bảng/hình | lệnh | đầu ra |
|---|---|---|
| Bảng hiệu chuẩn (tab:calib) | `python scripts/calibrate.py ; python scripts/compare_runs.py --calib <run máy A> <run máy B>` | exports/p4/diag/calib_compare.{md,json} |
| Quy mô GT v3 (tab:gt-v3) | `python scripts/gt_v3_build.py ; python scripts/gt_v3_apply.py` | exports/gt_v3/… |
| Độ phủ vòng 2 (tab:ceil) | `python scripts/p4_round2_summary.py --src <gom results/*-round2-*>` | exports/p4/round2/summary.{md,json} |
| Độ phủ t03 sau AIMD | `python scripts/p4_round2_summary.py --src <results/*-round2-429-*> --out exports/p4/round2/summary_t03_aimd --title …` | exports/p4/round2/summary_t03_aimd.{md,json} |
| Bảng 429 | `python scripts/p4_round2_429.py --src …` | exports/p4/round2/… |
| Mục dự báo chưa thu (RESULT 29) | `python scripts/p4_round2_missed.py --src …` | exports/p4/round2/… |
| EV6 (tab:ev6) | `python scripts/ev6_run.py (Azure, 10 lần × 2 tốc độ)` | exports/ev6/… |
| Cận trên U*(B) | `python scripts/p7_ustar.py --src <round2> --src429 <round2_429> [--pilot exports/p7/pilot_summary.json]` | exports/p7/ustar.{md,json} |
| Pilot P7 (bảng baseline, recall–ngân sách, Pareto) | `python scripts/run_queue.py queues/pilot2/<máy>.yaml --machine <máy> ; chấm 30a` | exports/p7/pilot_summary.{md,json}, exports/p7/figs/*.pdf (30a, sau pilot) |
| KPI lineage | `python scripts/kpi_lineage.py --round2 … --round2-429 … --pilot …` | exports/kpi/lineage.{md,json} |
| KPI an toàn | `python scripts/kpi_safety.py --round2 … --pilot … --tests <pytest -rA> --tests-commit <sha>` | exports/kpi/safety.{md,json} |
| KPI tái lập | `python scripts/kpi_repro.py --pip-freeze … --tool-versions …` | exports/kpi/repro.{md,json} |
| SBOM (TASK 32g) | `python scripts/kpi_sbom.py` | exports/kpi/sbom/{index.md,index.json,*.spdx.json.gz} |

## SBOM

30/30 SBOM (SPDX 2.3, gzip) bằng `anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a` (syft 1.57.2): 29 image ghim + mã repo (requirements đã commit; range/gen/requirements.txt chỉ có PyYAML>=6.0 không ghim -> syft bỏ qua). Danh sách + số gói: exports/kpi/sbom/index.md; lệnh `python scripts/kpi_sbom.py`.

