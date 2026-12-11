# TOOLS — image digests đã pin (reproducibility)

Mọi image dùng theo digest `@sha256` để cố định bản dựng range + adapter.

## Range (compose.py)

| image | tag nguồn | digest |
|---|---|---|
| nginx | 1.27-alpine | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` |
| httpd | 2.4-alpine | `httpd@sha256:070da7661f0be8a05430b2c125c0cde9e53176b4048c813024021969a0e3893c` |
| owasp/modsecurity-crs (nginx) | nginx | `owasp/modsecurity-crs@sha256:7698c48a41a43138ae317feeec964d1515b861cc1d9e50617bc1cdfe9f314e1d` |
| owasp/modsecurity-crs (apache) | apache | `owasp/modsecurity-crs@sha256:e387db49158de654328b5cc5eff9588ff03131d9b081ddfae29a953ecf92b66a` |
| coredns/coredns | 1.11.3 | `coredns/coredns@sha256:9caabbf6238b189a65d0d6e6ac138de60d6a1c419e5a341fbbb7c78382559c6e` |
| jasonish/suricata | 7.0.7 | `jasonish/suricata@sha256:b76d6bc42a572757d01b9289f1da250c6414ae69183505f694f75cd14025129f` |
| zeek/zeek | 6.0 (6.0.4) | `zeek/zeek@sha256:0e2627b9cdad9a3c6f130f67693f79da822cfff61d7c995b575d104454f0f070` |

## Adapter recon

| image | tag nguồn | digest | nơi pin |
|---|---|---|---|
| projectdiscovery/dnsx | latest | `projectdiscovery/dnsx@sha256:8fced0bedf3655e06c9f1805f6277d60d4988a4b13209e24b3d7cde7baa656ec` | src/reconf/actions/passive_dns.py |
| projectdiscovery/httpx | latest | `projectdiscovery/httpx@sha256:f8275a7c6aaec187249df9eaf4ad9196f4677adfc6a51a47b4aaa1d4db4f8ffc` | src/reconf/actions/http_probe.py |
| projectdiscovery/naabu | latest | `projectdiscovery/naabu@sha256:67c120a669954b768354197fc04328e08027898dc821bc8f276b3e26cd21f6aa` | src/reconf/actions/naabu.py |
| projectdiscovery/nuclei | latest | `projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb` | src/reconf/actions/nuclei.py |

## Wordlists

| file | số dòng | sha256 | dùng bởi |
|---|---|---|---|
| range/wordlists/dns.txt | 8 | `3de0bf47b01d8a44c2a1f3c0f615a3635122d56241052f777690cf1d3d4d2a53` | passive_dns (wet_slice.build_plan) |
| range/wordlists/content_discovery.txt | 9 (dòng 1 rỗng = root `/`) | `037ec5e76ceb77819b440fe80639801e782d683931a4ff53c087a8c189c4601d` | content_discovery (wet_slice.build_plan) |
| range/wordlists/dns_common.txt | 53 (8 dòng đầu = dns.txt + 45 subdomain chung theo thứ tự danh sách top-N công khai; KHÔNG chọn theo range) | `2919cc9324d82ea4a26d5ee8b33f8ddafe63c2b9d259b0e82169373c724b82f4` | baselines (mọi profile; low = 4 từ đầu) |
| range/wordlists/content_discovery_ext.txt | 29 (9 dòng đầu = content_discovery.txt + 20 path chung, 0 trùng GT t01–t06) | `66d412477bf950f271ca84eb458e126f2174121e60e32b6414cac2d1c363ed9d` | baselines profile `aggressive`, `historical_moderate`, `historical_comprehensive` (+ đuôi bigRecon) |

## Nuclei templates

| file | template-id | sha256 |
|---|---|---|
| range/nuclei/templates/exposed-admin-panel.yaml | exposed-admin-panel | `3c0d6dbb85a21aac0b7d6164d372bdb649665b8f25e6593af0b21e98331f5a02` |

sha256 tính trên file LF. nuclei.py ghi sha256 này vào `attributes["template_sha256"]` của exposure fact.

## Đo tài nguyên (oracle, baselines/runner.py)

| thành phần | image | ghi chú |
|---|---|---|
| `meter-reconf` (CgroupMeter) | httpx digest ở mục Adapter recon, `--entrypoint sh` | `--network none`, mount `/sys/fs/cgroup` chỉ-đọc; đọc `cpu.stat usage_usec` + `memory.peak` của container `reconf-*` mỗi ~0.1 s. Không gửi traffic, policy không đọc được. |

## Defender rules (eval)
- ET Open: sha256 314652ab080d3116c87dabbc68bf31f716b28add6377b8fb09e79cbfe62e442c, 53,151 luật, EXTERNAL_NET=any (attacker cùng /24).
- CRS: BLOCKING_PARANOIA=1 + DETECTION_PARANOIA=2 (PL2 chỉ log).
- Cờ compose.py: --et-open, --crs-detect-pl=2 (mặc định tắt → M3 tái lập nguyên trạng).
