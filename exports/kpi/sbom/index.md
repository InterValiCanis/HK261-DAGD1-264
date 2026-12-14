# SBOM (TASK 32g, bổ sung sau pilot)

Công cụ: `anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a` (syft 1.57.2), chạy `--network none`, đọc image qua docker socket, tắt kiểm cập nhật. Định dạng SPDX 2.3 JSON nén gzip. Tệp SPDX không tất định bit-cho-bit (namespace ngẫu nhiên + thời điểm); `packages_sha256` = sha256 danh sách `tên@phiên bản` đã sắp xếp, tất định với cùng image + cùng syft.

| image / nguồn | vai trò | số gói | tệp | packages_sha256 |
|---|---|---|---|---|
| `adminer@sha256:2bfb3d6874046c6323f853a22c4bd744ac707219636074fb9f2e042b9668a370` | mục tiêu | 51 | adminer_2bfb3d687404.spdx.json.gz | `e547971272a46d51` |
| `bkimminich/juice-shop@sha256:bf5cb00387fe6dee800d8171cd99ede78a9096d59aa88875d39ad48e9558148f` | mục tiêu | 618 | bkimminich_juice-shop_bf5cb00387fe.spdx.json.gz | `ad1b5333cf19a945` |
| `caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b` | mục tiêu | 182 | caddy_4851e54a46b2.spdx.json.gz | `81b99daf041a7c45` |
| `coredns/coredns@sha256:9caabbf6238b189a65d0d6e6ac138de60d6a1c419e5a341fbbb7c78382559c6e` | cảm biến/hạ tầng | 125 | coredns_coredns_9caabbf6238b.spdx.json.gz | `e4562fe588d8c8b0` |
| `ghost@sha256:f95d7870fe68a6f3724f63d54358323501e0a733b408b6980d354025dfe5fff3` | mục tiêu | 1554 | ghost_f95d7870fe68.spdx.json.gz | `1b555e5fe9e9a86f` |
| `gitea/gitea@sha256:87a67ee09d3ae0d1df5fda5dcda3e2a1f9236a45b0a59025d6e00e46adc43bef` | mục tiêu | 339 | gitea_gitea_87a67ee09d3a.spdx.json.gz | `e2231db6cbc9623b` |
| `grafana/grafana-oss@sha256:5dad0df181cb644a14e13617b913b261a54f7d4fd4510721dba420929f35bea2` | mục tiêu | 713 | grafana_grafana-oss_5dad0df181cb.spdx.json.gz | `e513e1e65755aa40` |
| `httpd@sha256:070da7661f0be8a05430b2c125c0cde9e53176b4048c813024021969a0e3893c` | cảm biến/hạ tầng | 43 | httpd_070da7661f0b.spdx.json.gz | `098f8ac9b870167e` |
| `jasonish/suricata@sha256:b76d6bc42a572757d01b9289f1da250c6414ae69183505f694f75cd14025129f` | cảm biến/hạ tầng | 211 | jasonish_suricata_b76d6bc42a57.spdx.json.gz | `469962f517916452` |
| `mariadb@sha256:221c31c85c2243416cd7067326bc803694243bcf1d1edd3e655bee3e3124a476` | mục tiêu | 154 | mariadb_221c31c85c22.spdx.json.gz | `48b15f449db64074` |
| `mysql@sha256:7dcddc01f13bab2f15cde676d44d01f61fc9f99fe7785e86196dfc07d358ae2b` | mục tiêu | 142 | mysql_7dcddc01f13b.spdx.json.gz | `91bc762282ebd22e` |
| `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | mục tiêu | 69 | nginx_65645c7bb6a0.spdx.json.gz | `7bcd74d303548034` |
| `owasp/modsecurity-crs@sha256:7698c48a41a43138ae317feeec964d1515b861cc1d9e50617bc1cdfe9f314e1d` | mục tiêu | 172 | owasp_modsecurity-crs_7698c48a41a4.spdx.json.gz | `ec244f0860a19e93` |
| `owasp/modsecurity-crs@sha256:e387db49158de654328b5cc5eff9588ff03131d9b081ddfae29a953ecf92b66a` | cảm biến/hạ tầng | 148 | owasp_modsecurity-crs_e387db49158d.spdx.json.gz | `de07ee7c9e2d3b1a` |
| `phpmyadmin@sha256:fdc649bd0f1aeef696807e6fe26fb727ccb82aea8505cf2740719b0132ab4fcd` | mục tiêu | 285 | phpmyadmin_fdc649bd0f1a.spdx.json.gz | `fd5b1a9b2199eb75` |
| `projectdiscovery/dnsx@sha256:8fced0bedf3655e06c9f1805f6277d60d4988a4b13209e24b3d7cde7baa656ec` | adapter cũ (baseline v1) | 136 | projectdiscovery_dnsx_8fced0bedf36.spdx.json.gz | `d74b405c3e34b091` |
| `projectdiscovery/httpx@sha256:f8275a7c6aaec187249df9eaf4ad9196f4677adfc6a51a47b4aaa1d4db4f8ffc` | adapter cũ (baseline v1) | 336 | projectdiscovery_httpx_f8275a7c6aae.spdx.json.gz | `ea9ac02ed6c40e0e` |
| `projectdiscovery/naabu@sha256:67c120a669954b768354197fc04328e08027898dc821bc8f276b3e26cd21f6aa` | adapter cũ (baseline v1) | 144 | projectdiscovery_naabu_67c120a66995.spdx.json.gz | `6f46e941bb0b1c39` |
| `projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb` | worker/Nuclei/oracle | 676 | projectdiscovery_nuclei_582d5546902e.spdx.json.gz | `491ade8e461fab8d` |
| `prom/prometheus@sha256:e04987641b57704f408e31f6373ba4138ecf27cb4a165d24aabb6c38fddd0f06` | mục tiêu | 443 | prom_prometheus_e04987641b57.spdx.json.gz | `88565f62467fe7fc` |
| `python@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612` | worker/Nuclei/oracle | 47 | python_f78d4aeebc79.spdx.json.gz | `e02f9056b78d96c1` |
| `range/caddy-ratelimit@sha256:2ff51005598349e62ae9e411f6a4e2f4f296926270e65da3fb1df82c64ee7b7a` | mục tiêu | 183 | range_caddy-ratelimit_2ff510055983.spdx.json.gz | `98588c2b14f47c0b` |
| `range/minio@sha256:39b48eb4bec59bc5c96699166c063b3e271a1470bda7b8ae224c41324ba9c923` | mục tiêu | 258 | range_minio_39b48eb4bec5.spdx.json.gz | `f30c770e1ec85759` |
| `range/petclinic@sha256:41c03b678aaae26d04915d6094c58a4d56c0a85fad41cacc21644a6904af9801` | mục tiêu | 249 | range_petclinic_41c03b678aaa.spdx.json.gz | `d0fa53032a4a9f72` |
| `repo:range-v2` | mã repo (requirements đã commit) | 4 | repo_range-v2.spdx.json.gz | `f53fda8d87c3aae6` |
| `swaggerapi/petstore3@sha256:7013040e865d642be5ddafd113116710acdb16addb0c4c59d29f0a6d68d2aa93` | mục tiêu | 195 | swaggerapi_petstore3_7013040e865d.spdx.json.gz | `c739e98a7ef3b68e` |
| `traefik@sha256:e7db1d52872c35deece0a5094549bd49ff8f63f940b88b92b9fc6a48a80c729a` | mục tiêu | 388 | traefik_e7db1d52872c.spdx.json.gz | `c41a2e9da4b15840` |
| `wordpress@sha256:06b0e31efc424ad870f9c536eb9cf9f10073d854ef8fa7f33d3702d340218df8` | mục tiêu | 103 | wordpress_06b0e31efc42.spdx.json.gz | `58067b547a0e9a0a` |
| `wordpress@sha256:5d2c212561c4b5442ebc4d98933a9cbadcf3dee8888ed3fd9ed44667c27cc905` | mục tiêu | 274 | wordpress_5d2c212561c4.spdx.json.gz | `8bbea240f31f6fc8` |
| `zeek/zeek@sha256:0e2627b9cdad9a3c6f130f67693f79da822cfff61d7c995b575d104454f0f070` | cảm biến/hạ tầng | 182 | zeek_zeek_0e2627b9cdad.spdx.json.gz | `72ebd8f5ba0a6498` |

Lệnh: `python scripts/kpi_sbom.py` (đọc danh sách image từ exports/kpi/repro.json).
