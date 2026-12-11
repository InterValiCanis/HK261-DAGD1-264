# Nhật ký thay đổi thư viện action (range-v2)

Mỗi thay đổi ghi: lý do theo thực hành chung của trinh sát web, nhãn trượt nhắm tới (taxonomy đã khoá
`range/catalog/gt/unreachable_taxonomy.yaml`, commit 26fb6fc), và `c_max` (cận trên chi phí, tính trước khi chạy từ
tham số). Mọi thay đổi đều nằm trong `library_config()`, nên `library_config_sha256` của vòng 1 khác vòng 0.
**Không thêm wordlist nào** (`RS.WORDLISTS` không đổi; test `test_wordlists_are_seclists_cuts_and_overlap_with_gt_manifest_is_reported`
vẫn giữ). Chưa chạy đo trần vòng 1.

## Vòng 1: action mới và giới hạn

| thay đổi | lý do (thực hành chung) | nhãn trượt nhắm tới | c_max |
|---|---|---|---|
| `crawl_deep_large` (số 25, sau `crawl_deep`): BFS tất định, độ sâu ≤ 5, ≤ 500 trang, cùng origin | Spider mặc định của công cụ phổ biến (ZAP spider, katana `-d`) đi sâu hơn 3 tầng; ứng dụng tài liệu/CMS có cây trang sâu | M2 (crawl_limit: mục được tham chiếu nhưng ngoài giới hạn độ sâu/số trang) | `max_pages` = 500 |
| `dirlist_expand` (số 26, sau `cd_tech_specific`): khi bộ phân loại Q1 `is_listing` nhận diện trang liệt kê thư mục, GET mọi mục (≤ 200/thư mục, ≤ 10 thư mục đã biết), đệ quy ≤ 2 cấp (cấp 2: mục của ≤ 10 thư mục con là trang liệt kê) | Liệt kê thư mục là nguồn đường dẫn trực tiếp; công cụ phổ biến (dirhunt, wget `-r -np`) duyệt hết mục thay vì chỉ ghi nhận trang liệt kê | M2 (mục được tham chiếu từ trang công khai nhưng ngoài giới hạn crawl), M1 (đường dẫn không có trong wordlist nhưng nằm trong liệt kê) | Σ min(200, số mục) theo thư mục + 10 × 200 |
| Trích đường dẫn từ thân JSON trong crawl (khoá `href`, `link`, `links`, `_links` (HAL), `routes` (WordPress REST index), `url`, `uri`, `path`, `self`, `next`, `prev`; thân bị cắt → regex khoá:giá trị) | API REST công bố liên kết trong thân (HAL, JSON:API, chỉ mục `/wp-json`); katana/hakrawler trích URL từ JSON | M2 / M1 cho endpoint API chỉ được tham chiếu từ JSON | không đổi (vẫn ≤ `max_pages` của crawl) |
| `js_link_extract`: tối đa 30 → **100** file JS / origin | SPA hiện đại chia bundle thành nhiều chunk; LinkFinder/katana `-jc` không giới hạn 30 | M2 (js_link_extract cap) | `JS_MAX` = 100 |
| `cd_tech_specific`: **giữ nguyên** danh sách đã khoá ở P4 (`tech_wordpress`, `tech_php`, `tech_go`, `tech_node`) | — | — | không đổi |

Spring: danh sách `cd_tech_specific` và `PRODUCT_STACK` **không có** Spring/Java, nên không có gì để bỏ. Ghi chú: họ
Java (Spring PetClinic trong `range/catalog.yaml`) thuộc held-out, và thư viện không được có wordlist/ánh xạ riêng cho họ này.

## Vòng 1: sửa lỗi DAG/điều kiện (chẩn đoán M3 vòng 0, `exports/p4/diag/m3_diagnosis.md`)

| lỗi | sửa | nhãn trượt nhắm tới | c_max |
|---|---|---|---|
| Header `Host` thiếu cổng khác mặc định → app dựng `Location` tuyệt đối mất cổng → redirect bị coi là sang origin khác | `labhttp.host_value` (RFC 9110 §7.2), dùng chung oracle + attacker | M3 (origin "không sống"), mục "chưa phân loại" `da_hoi_nhung_nhan_redirect` | không đổi |
| `/` redirect sang cổng khác cùng host + scheme (MinIO API → console) → origin "không sống" | `root_live`: dịch vụ riêng trên cổng khác ⇒ sống; nâng cấp http→https / đổi host vẫn là bí danh | M3 | không đổi (các action origin có c_max riêng) |
| Tên có nguồn chứng thực (pDNS/CT/TLS) bị gán wildcard chỉ vì `/` ở cổng 80 giống tên ngẫu nhiên | `vhost_enum` kiểm lại các tên đó trên từng cổng web mở của IP | M3 | `vhost_enum`: n + 2 + số tên chứng thực nghi wildcard |
| Tên do `vhost_enum` xác nhận không bao giờ được `http_probe` (http_probe chạy trước) | `vhost_enum` ghi chính phản hồi `GET /` (Host = tên) làm probe của origin (tên, cổng), không gửi thêm request | M3 | không đổi |

## Trước hiệu chuẩn: vân tay theo tiền tố thư mục (bộ phân loại dùng chung)

| thay đổi | lý do | c_max |
|---|---|---|
| Sau lô chính của `cd_*`, `cd_tech_specific`, `crawl_*`, `dirlist_expand`, `nuclei_*`: tiền tố thư mục có ≥ `PREFIX_K` = 5 phản hồi exists **cùng chữ ký hành vi** → gửi `PREFIX_PROBES` = 3 đường dẫn ngẫu nhiên dưới tiền tố (tối đa `PREFIX_MAX` = 4 tiền tố/lô). Cả 3 cùng chữ ký → mọi phản hồi khớp dưới tiền tố là soft404 (`prefix_<status>`); fact của lô (và fact cũ cùng URL) bị rút | Grafana trả 401 cho mọi `/api/*` (FP hàng loạt vòng 0) | + `PREFIX_PROBES × PREFIX_MAX` = 12 cho các action trên |
| Oracle: cùng hàm, k = 1, không trần, trên mục GT exists → mục khớp sang tầng **U1** (`indistinguishable_under_prefix`), `gt["indistinguishable_prefixes"]` | đối xứng Q1 | (oracle) |
| Bộ chấm: fact khớp U1, fact dưới tiền tố đã xác nhận (cùng status), file tĩnh (`STATIC_EXT`) → trung tính | GT không tính file tĩnh | — |

## Trước hiệu chuẩn (11/12): khoá bộ phân loại — dạng có `/` cuối và anh em theo chuỗi

Hằng số **khoá từ commit này** (không đổi về sau; `src/reconf/classify.py`, `src/reconf/lib/library.py`). Bộ phân loại
dùng chung oracle + bộ chấm (Q1). Mẫu bị chặn (429/CRS) không bao giờ lập vân tay.

| thay đổi | lý do | hằng số | cộng vào `c_max` |
|---|---|---|---|
| Vân tay dạng có `/` cuối: khi cả `BEHAVIOR_MIN` = 3 đường dẫn ngẫu nhiên dạng không `/` đều nhận 3xx (vd WordPress thêm `/`), gửi `SLASH_PROBES` = 3 đường dẫn ngẫu nhiên có `/` cuối; vân tay riêng chỉ áp cho đường dẫn kết thúc bằng `/` | WordPress trả trang 200 lặp lại đường dẫn cho mọi `.../` không tồn tại (nhóm (iii) lớn nhất ở t04-s1) | `SLASH_PROBES` = 3 | + 3 cho `tech_fingerprint`, `cd_tech_specific`, `cd_*` (một lần mỗi origin) |
| Anh em theo CHUỖI: gốc chuỗi S (không `/` ngăn cách) có ≥ `SIBLING_K` = 5 phản hồi exists cùng chữ ký → gửi `SIBLING_PROBES` = 3 đường dẫn `S<ngẫu nhiên>`; cả 3 cùng chữ ký → mọi phản hồi khớp bắt đầu bằng S là không phân biệt được | Grafana 401 cho mọi `/api*` (vd `/apibuild.pyc`), Juice `/api/users*` | `SIBLING_K` = 5, `SIBLING_MAX` = 4, `SIBLING_PROBES` = 3 | + `SIBLING_PROBES × SIBLING_MAX` = 12 cho `cd_*`, `cd_tech_specific`, `crawl_*`, `dirlist_expand`, `nuclei_*` (cộng với 12 của tiền tố → 24) |
| Oracle: cùng hàm, k = 1, không trần số gốc; mục GT exists khớp → tầng U1 (`indistinguishable_under_string_sibling`) | đối xứng Q1 | — | (oracle; ghi vào audit) |

## Ghi chú GT (không phải thay đổi thư viện): phương án A′, 11/12

GT độc lập với công cụ được chấm: bỏ việc thêm mục rút từ FP (`fp_adjudication.yaml` chỉ còn là kiểm hồi quy). Nguồn GT
endpoint bổ sung: điểm vào PHP nhóm (a) liệt kê có đặc quyền từ cây file docroot của image đúng digest
(`range/catalog/gt/privileged_php.yaml`, sinh bởi `scripts/gt_php_enum.py`, quy tắc `range/gen/v2/gt/privileged_php.py`);
nhóm (b), (c) và file tĩnh trung tính. Bộ chấm: `verified_unlisted` và `alias_origin` (bảng định tuyến có đặc quyền
`gt["routing"]`) là trung tính, không bao giờ cộng TP.


## Nguồn bất định đã khai (SV 11/12/2026, TASK 10) — vòng 1 giữ nguyên thư viện

- Nuclei payload-concurrency: runner chạy `-c 1 -bs 1` nhưng không `-pc` (mặc định 25) → template có payloads +
  `stop-at-first-match` (`exposure/swagger-api`, `tech/graphql-detect`) gửi payload song song; chênh ≤ 7 request/action
  giữa máy, recall macro không đổi. Khai báo: `exports/p4/diag/nondeterministic_sources.{md,json}`.
- Trang liệt kê bị cắt của Juice Shop (Content-Length > byte gửi): bất định PHÍA MỤC TIÊU, không sửa thư viện; cùng file khai báo.
- `compare_runs --calib`: tiêu chí KHÔNG đổi (cost_equal, facts_equal tuyệt đối); chỉ gắn nhãn "lệch thuộc nguồn bất
  định đã khai" khi mọi lệch fact/chi phí nằm trong danh sách (kết quả vẫn LECH).

### ĐÃ LÊN LỊCH cho phiên bản thư viện kế tiếp (vòng 2 hoặc bản đóng băng)
- `-pc 1` cho `nuclei_tech`, `nuclei_exposure_info`; sau đó chạy lại hiệu chuẩn 3 máy, yêu cầu `cost_equal` và
  `facts_equal` tuyệt đối.
- (THAY mục "tránh DNS của Nuclei..." của 11d - quyết định SV 11/12 13:55, TASK 14) Nuclei `nuclei_tech`,
  `nuclei_exposure_info` chạy `-rl 19`: cửa sổ cố định 19/s -> 2 cụm ≤ 38 + DNS ≤ 2 -> ≤ 40 trong MỌI cửa sổ trượt 1 s.
  BỎ ngoại lệ 2R: ngưỡng kiểm tốc độ của Nuclei = R + WORKER_BURST = 41 như mọi action (không còn ngưỡng riêng 81).
  Giữ `-pc 1` (mục trên). c_max của 2 action KHÔNG đổi (số request theo allowlist); thời lượng tăng: theo chi phí thực
  vòng 1 (7 run: nuclei_tech 54 994, nuclei_exposure_info 32 766 đơn vị) ≈ +2 424 s tổng (≈ +40 phút / 7 run,
  ≈ +5,8 phút/run). Bằng chứng t02-s1: `exports/p4/diag/t02s1_invalid_rate.md`. Code chuẩn bị ở nhánh `round2-prep`
  (KHÔNG áp dụng vào range-v2 trước khi bắt đầu vòng 2).

## Vòng mở rộng 2 (CUỐI CÙNG) — TASK 22, nhánh `round2-prep` (chưa áp dụng vào range-v2, chưa chạy lab)
Không thêm wordlist; mọi kỹ thuật là regex/luật chung (kiểu LinkFinder/jsluice); test `tests/test_round2_js.py` cấm hằng
chuỗi route của ứng dụng trong mã mới. Nhãn trượt nhắm tới theo `exports/p4/round1/r2_diagnosis.md` (TASK 19).
1. `js_link_extract` nhận route đứng sau `}` (template literal) và trước `${`. Nhắm: `js_template` (34). c_max không đổi.
2. Ghép tiền tố + đoạn: tiền tố rút từ phép gán trong chính file JS (tên biến chứa prefix/base/api/host/root/url/endpoint,
   giá trị bắt đầu `/`), lấy phép gán GẦN NHẤT trước vị trí dùng; ghép với `X + "/..."` và `${X}/...`. ≤ JS_COMBO_MAX = 200
   tổ hợp/file. Nhắm: `js_concat` (133). Chỉ là ỨNG VIÊN: được kiểm bằng crawl (c_max của crawl), js_link_extract không
   gửi thêm request. Hạn chế đã biết: tiền tố gán qua IIFE/biến toàn cục từ HTML (Traefik `window.APIUrl`) không bắt được.
3. Đường dẫn tương đối không `/` đầu (hoặc `./`) đuôi .json/.yaml/.yml → ứng viên gốc origin. Nhắm: `js_relative` (20).
4. Chunk JS import tương đối (`./x.js`, `../x.mjs`) được tải ở một lượt js_link_extract thêm cho origin (chỉ khi lượt
   trước sinh chunk MỚI); tổng file/origin ≤ JS_MAX + JS_CHUNK_MAX = 100 + 100. c_max mỗi lượt vẫn = JS_MAX. Nhắm:
   `lazy_chunk` (8).
5. Route tham số `${base}/${id}...` / `base + "/" + id`: 1 thể hiện/mẫu, id = khoá `id` của phần tử đầu trong phản hồi
   JSON dạng danh sách đã quan sát ở `base` (hoặc `{"data": [...]}`), không có thì `1`. ≤ JS_PARAM_MAX = 50 mẫu/file.
   Nhắm: `js_param_route` (55). Kiểm bằng crawl như mục 2.
6. DAG MinIO: KHÔNG có lỗi DAG (mọi cổng mở đã http_probe theo IP và theo tên đã biết). M3 đến từ origin GT dưới tên
   miền chưa phát hiện (miss domain_dns). Không sửa — cần quyết định (xem RESULT 22).
7. Nuclei `-rl 19 -pc 1 -c 1 -bs 1 -retries 0 -timeout 5` (một nguồn `L.nuclei_flags`, runner dựng lệnh từ đó).
8. `library_config` băm thêm `nuclei_run` (cờ chạy Nuclei) và `js_v2` (các trần mới + sha256 đoạn mã trích JS của
   worker). Ngưỡng kiểm (R+1) vẫn KHÔNG nằm trong băm. Test: đổi -rl/-pc → hash đổi.
9. (SV duyệt 11/12 ~17:03, thay ghi chú mục 6 ở trên) Action mới `ip_sweep` (số 27, nhóm ports, đích = dải CIDR):
   CHỈ quét dải IP được KHAI trong phạm vi uỷ quyền đưa cho công cụ (`roe.json` → `allow_cidrs`; đã kiểm: mọi biến thể
   dev/held-out khai `allow_cidrs: [target_cidr]` cùng `allow_domains`). Gateway nhận đích CIDR chỉ khi dải nằm TRỌN
   trong một allow_cidr (test). Kỹ thuật chung: TCP connect (kiểu host discovery TCP ping), tái dùng cổng
   `ports_web` + `ports_web_alt` (9 cổng, không thêm wordlist); IP không phản hồi ở cổng đầu → bỏ các cổng còn lại;
   IP có cổng mở → fact `ip` + trạng thái cổng → các action quét cổng / http_probe sẵn có chạy tiếp theo DAG.
   Thứ tự: ngay sau dns_brute_large. c_max = (số địa chỉ host trong dải chưa biết) × 9 (dải ≤ SWEEP_MAX_ADDR = 1024
   địa chỉ; /24 → ≤ 254 × 9 = 2 286). Chi phí thực ≈ 1 đơn vị / IP vắng + 9 / IP sống; thời gian ≈ 1 s / IP vắng (hết
   giờ connect) → ≈ 4 phút / biến thể /24. Nhắm: M3 (origin dưới tên miền chưa phát hiện, vd t01-s1 10.10.0.68).
   Luật chấm KHÔNG đổi (bí danh IP↔tên vẫn trung tính).
