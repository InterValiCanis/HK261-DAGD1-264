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

### TASK 25 (SV duyệt trong chat 11/12 22:37 "thêm vào trước khi chạy vòng 2") — nhánh `round2-prep`
Không wordlist mới; không hằng chuỗi route của ứng dụng (test `tests/test_round2_js.py` quét cả vùng mã mới
`note_json_id`…`record_http`; fixture `tests/test_round2_docs.py` chỉ dùng tên bịa `zz*`). Nhãn nhắm theo
`exports/gt_v3/r2_bound_v3.md` (RESULT 23 — trượt còn lại theo GT v3); cận trên mới `exports/gt_v3/r2_bound_v3_task25.md`.
10. (25a) BỎ trần số file JS / origin (thay mục 4 và trần 100 của vòng 1). Nguyên tắc: như `katana -jc` — tải MỌI file JS
    đã được tham chiếu (crawl + chunk import tương đối); không chọn con số theo biến thể. c_max(js_link_extract) = số file
    trong danh sách lúc lập kế hoạch (biết trước khi chạy). Nhắm: M2 crawl_limit (Grafana ~784 file JS công khai).
11. (25a) Action mới `extracted_verify` (số 28, nhóm http, ngay sau js_link_extract): GET mọi đường dẫn TRÍCH (JS,
    tham số, spec, chỉ mục REST, JSON) chưa kiểm của origin + tải tài liệu API (.json/.yaml/.yml hoặc liên kết tài liệu)
    với DOC_CAP. NGÂN SÁCH RIÊNG: c_max = số tài liệu + số đường dẫn chờ lúc lập kế hoạch; đường dẫn trích KHÔNG còn vào
    hàng ứng viên của crawl (mục 2, 5 trước đây "kiểm bằng crawl") → không tranh trần trang crawl. Có bước vân tay tiền
    tố như crawl/cd. Mỗi đường dẫn thử đúng một lần (kể cả khi hết ngân sách giữa chừng); Gateway từ chối → không đề
    xuất lại origin. Nhắm: M2 crawl_limit (đường dẫn JS bị đẩy khỏi trần trang).
12. (25b) Chỉ mục REST dạng `{"namespaces": [...], "routes": {mẫu: {"methods": [...]}}}` (WordPress REST API
    discovery): phát hiện qua header `Link` / thẻ `<link>` có rel `https://api.w.org/` hoặc `service-desc` (RFC 8631),
    hoặc bất kỳ phản hồi JSON có dạng trên. Mẫu có GET → MỘT thể hiện: nhóm `(?P<tên>…)` = id đã quan sát của gốc (mục
    5), không có thì `1`; còn ký tự regex → bỏ. Gốc = đường dẫn chỉ mục; chỉ mục dạng tham số truy vấn giá trị `/`
    (vd `?rest_route=/`) → mẫu vào tham số đó. Chỉ GET. Nhắm: endpoint `/wp-json/*` trượt (WordPress).
13. (25c) Spec OpenAPI 3 / Swagger 2 (JSON, hoặc YAML theo đuôi/content-type) ở MỌI phản hồi exists (openapi_probe,
    crawl, cd, extracted_verify): mỗi path có thao tác GET → một đường dẫn; tiền tố từ `servers[0].url` (biến → default;
    origin khác trong ROE → vào hàng của origin đó; ngoài ROE → bỏ) hoặc `basePath`; tham số đường dẫn: example /
    schema.example / schema.default / default / x-example / examples (giải `$ref` nội bộ), không có → id quan sát hoặc
    `1`. Không gửi body, không tham số truy vấn. Thân tài liệu bị cắt (> BODY_CAP) → tải lại DOC_CAP qua extracted_verify.
    openapi_probe bỏ cách cũ (mọi path, mọi method, `{x}`→1, chỉ basePath). Nhắm: Grafana `/api/*` (spec
    `public/openapi3.json` được JS tham chiếu), mọi app có spec.
14. `library_config` băm thêm `js_v2.js_cap_rule`, `js_v2.doc_ext`; `js_max` = null; bỏ `chunk_max`; ORDER/NUM có action
    28 → library_config_sha256 đổi: e749e50f… (vòng 1) → dfb26b86c30257255bd964014387309b867b3182af049e971b0369fc0e28fa3e.
15. c_max (ước lượng, `exports/gt_v3/r2_bound_v3_task25.md`, cận TRÊN vì giả định mọi file JS trong kho được tham
    chiếu): js_link_extract Grafana ≤ 784 file/origin (trước 100/200); extracted_verify ≈ 135–1 080 đường dẫn/origin tuỳ
    app (Grafana ≈ 700 JS + 146 spec; WordPress 112 từ chỉ mục REST + ≈ 95 JS). C_lib ước lượng tăng +2,5k…+4,7k đơn vị
    /biến thể (kể cả ip_sweep 2 286); thời gian +0,17…0,18 giờ/biến thể. Kiểm thành phần trên container thật
    (`scripts/component_check.py --only wordpress,grafana_spec`): chỉ mục REST 112 GET (DOC_CAP, không cắt), Grafana
    openapi3.json 146 GET.

### TASK 26 + 26-6 (SV duyệt chat 11/12 ~23:25 "Dừng và thêm") — nhánh `round2-prep`
Chẩn đoán từng mục trượt vòng 1 theo GT v3: `exports/gt_v3/signal_audit.md` (range-v2; tín hiệu trong log thô vòng 1).
Không wordlist mới, không mẫu Nuclei mới, không hằng route ứng dụng.
16. (26 mục 1) Tên gốc ROE: dns_brute đã hỏi tên gốc nhưng chỉ ghi fact khi có bản ghi A; zone t03/t04 có tên gốc
    chỉ SOA/NS (NOERROR, không A) → bỏ sót. Sửa: tên gốc trả NOERROR → fact domain_dns (bằng chứng `noerror`); NXDOMAIN
    → không. Nhắm: domain_dns `example.lab` (t03-s1, t03-s2, t04-s1, t04-s2). c_max không đổi.
17. (26 mục 2, 26-6 b) Luật CHỈ dựa header (chữ ký header của bảng nhận diện + luật version_disclosure header đã khoá)
    được ĐÁNH GIÁ trên MỌI phản hồi có trạng thái (kể cả 429/502/404), không chỉ phản hồi `exists`; luật thân trang vẫn
    chỉ trên `exists`. Lý do: `Server:` là header của chính origin, không phụ thuộc trạng thái (Wappalyzer/httpx đọc
    header mọi phản hồi). Nhắm: technology `caddy` t03-s2 (Caddy chỉ lộ `Server: Caddy` trên 429/502 do proxy ngược giữ
    Server của backend). c_max không đổi.
18. (26-6 b) tls_san thêm đích IP:cổng TLS (KHÔNG SNI) cho IP trong phạm vi có cổng 443/8443/9443 mở (kiểu nmap ssl-cert
    trên IP): SAN/CN → tên như cũ; chữ ký chứng chỉ mặc định tự sinh `_CERT_SIG` (nguồn: doc.traefik.io/traefik/https/tls
    "default certificate", CN `TRAEFIK DEFAULT CERT`) → technology. Kiểm thành phần container thật
    (`component_check --only traefik_cert`): không SNI → CN TRAEFIK DEFAULT CERT → traefik; có SNI → chứng chỉ lab, không
    nhận. Nhắm: technology `traefik` (t01-s1, t01-s2). c_max: +1 mỗi IP×cổng TLS mở (≤ vài đơn vị/biến thể).
19. (26 mục 5, 26-6 b exposure) api_docs (luật b, mô tả đã khoá "Swagger UI, OpenAPI, REST index") nay được đánh giá
    đúng mô tả: thân 200 có `"namespaces"` và `"routes"` (chỉ mục REST) → api_docs. Nhắm: `api_docs:/wp-json` (t02-s1,
    t02-s2, t04-s2). c_max không đổi.
20. KHÔNG sửa (ghi lý do): (a) Prometheus `/query` admin_login — attacker có endpoint nhưng không có tín hiệu chung cho
    "UI quản lý không xác thực" (cần chuỗi đặc thù); (b) `/api/v1/status/{config,buildinfo}` — endpoint chưa từng được
    hỏi (khám phá), Nuclei allowlist ghim KHÔNG có mẫu Prometheus/Traefik/MinIO/Caddy (không thêm mẫu); (c) Juice
    `/metrics` t03-s1 — attacker chỉ nhận 429 (giới hạn tốc độ Caddy 300 sự kiện/phút/IP của t03); (d) PTR — DNS lab
    không có vùng ngược (giới hạn, không thêm PTR vào lab); AXFR — Corefile không bật transfer (không thêm, sản lượng 0);
    (e) ip_sweep — bộ ports_web_alt (7 cổng) là TẬP CON của bộ hiện tại (web + web_alt, 9 cổng) → giữ; cổng 8081
    (phpMyAdmin t02-s1) không thuộc bộ khoá nào; (f) apache — Server của backend bị proxy nginx ẩn (bảng D), không có tín
    hiệu; (g) tên miền M1 (objects, s3-console, storage-admin, db-admin) — attacker chưa từng truy vấn/thấy (không tín
    hiệu); (h) tên trong nội dung (CSP/CORS/JS) cần action phân giải mới — chưa có bằng chứng tín hiệu, không thêm.
21. `library_config` băm thêm `code_sha256` = sha256 toàn bộ `library.py` + `attack_worker.py` (xuống dòng chuẩn LF):
    mọi thay đổi cách dò/ghi fact đổi library_config_sha256 (trước đây chỉ băm hằng số + đoạn trích JS).
22. (Sửa sau hiệu chuẩn 7fc26d6, SV duyệt 12/12) Phạm vi chủ động LOẠI IP gateway của bridge lab (địa chỉ đầu của
    subnet = CHÍNH MÁY HOST), dù nằm trong allow_cidrs: `library.deny_ips_of(m)` suy từ subnet lúc chạy (KHÔNG ghi vào
    manifest — giữ niêm phong held-out), dùng cho Gateway công cụ (`deny_ips`, từ chối đích đó và mọi `ips` của ip_sweep
    chứa nó) và State (`in_scope_ip`). Lý do: ip_sweep gửi SYN tới máy host → kết quả phụ thuộc tường lửa của VM (Oracle
    `REJECT icmp-host-prohibited` → errno 113 → bỏ 8 cổng; máy nhà/Azure RST → 9 cổng) → hiệu chuẩn Oracle lệch −8; và
    attacker chạm host (rủi ro cách ly nếu host nghe cổng web). c_max ip_sweep /24: 254×9 → 253×9 (−9). Kiểm thành phần
    `gateway_scope` (IP đó trả lời ngay = có máy host; IP trống hết giờ; Gateway từ chối). Test `test_ip_sweep.py`.
23. (Sửa sau hiệu chuẩn eb96e3e, SV cho phép sửa tiếp tới khi đạt) Thân phản hồi NGẮN hơn Content-Length đã khai
    (Juice serve-index qua Traefik: `/ftp/quarantine/` nhận 7 879 hoặc 9 546 byte tuỳ lần → số mục liệt kê khác giữa
    máy, Oracle thiếu 4 endpoint `/ftp/quarantine/*.url`, Azure lệch chi phí crawl_deep −4): worker hỏi lại ĐÚNG
    `SHORT_RETRIES` = 2 lần, giữ thân DÀI NHẤT (cùng trạng thái), tối đa `SHORT_MAX` = 8 phản hồi ngắn / lần gọi. Chi
    phí tất định (việc "ngắn" là tất định ở các trang này); c_max mọi action HTTP qua worker (nhóm http, crawl, js, cd,
    dirlist) + `SHORT_COST` = 16. Kiểm thành phần `short_listing` (Juice + Traefik thật, 12 lần): thô {7 879, 9 546},
    sau sửa luôn 9 546 / 4 mục / 3 đơn vị. Test `tests/test_round2_facts.py`. Xác suất cả 3 lần đều ngắn (ước theo 2/12)
    ≈ 0,5 % mỗi trang — còn lại vẫn thuộc nguồn bất định đã khai số 2.
24. (Sửa sau lỗi vòng 2 Azure t03-s1 @3f56005, 12/12) Range: Caddyfile ghi access log với `mode 0644`. Caddy mặc định
    tạo `/logs/access.log` 0600 chủ root trên bind mount → trên VM Linux harness (`p4_run` → `pilot_v2.log_marks`, đo
    chi phí của runner, nén cuối run) PermissionError; máy nhà (Docker Desktop) không bị. KHÔNG đổi thư viện (hash
    a6c9576f giữ nguyên), không đổi manifest (niêm phong held-out giữ). Kiểm thành phần `caddy_log_readable` trên VM Linux.

### TASK 28 + bổ sung (SV quyết chat 12/12 09:51 / 09:53 — SAU KHI đã xem kết quả vòng 2 ở t03)
Lý do chính: an toàn / đạo đức kiểm thử — ~94% request của attacker tới t03 nhận 429 ở cả vòng 1 và 2; công cụ phải lùi khi
máy chủ báo quá tải. KHÔNG phải vòng mở rộng thứ 3: không thêm action / kỹ thuật dò. Báo CẢ HAI số cho t03 (vòng 2 đã đo,
và sau khi có lùi tốc độ). Hằng số dưới đây ghi TRƯỚC khi chạy, KHÔNG chỉnh theo kết quả.
25. Tốc độ theo origin, AIMD (cài CHUNG trong worker; không cấu hình riêng cho Caddy / t03 / tên origin nào). Khoá origin =
    `scheme://host:port` (như okey). Mỗi origin khởi đầu tốc độ = R = 40 (trần ROE giữ nguyên; Gateway vẫn kiểm R):
    - gặp 429: `rate = max(AIMD_MIN_RATE = 1, rate × AIMD_DECREASE = 1/2)`; có header Retry-After (giây hoặc HTTP-date)
      thì CHỜ đúng giá trị đó, trần `RETRY_AFTER_CAP_S = 60` s; không có thì chỉ giảm tốc;
    - sau mỗi `AIMD_RECOVER_N = 20` phản hồi LIÊN TIẾP không phải 429 từ origin đó: `rate = min(R, rate × AIMD_INCREASE =
      1,25)`;
    - request bị 429 thử lại ĐÚNG `RETRY_429 = 1` lần (sau khi chờ / giảm tốc), mọi lần thử lại tính chi phí;
    - trạng thái tốc độ theo origin GIỮ qua các action (bộ điều khiển lưu `state.origin_rates`, truyền vào / nhận về mỗi
      lần gọi worker); Nuclei chạy `-rl` theo tốc độ hiện thời của origin: `max(1, (min(R, rate_origin) − 2) // 2)`
      (ở R = 40 vẫn là 19 như cũ);
    - origin KHÔNG trả 429: không thêm nhịp riêng → chuỗi request và thời điểm y như trước (test).
    c_max: mọi action HTTP qua worker (nhóm http, crawl, js, cd, dirlist) nhân `1 + RETRY_429 = 2` (lô chính + bước hiệu
    chuẩn tiền tố + dự phòng thân ngắn) — biên cho trường hợp mọi request đều bị 429 một lần.
    KHÔNG hiệu chuẩn lại cho thay đổi 429 theo quyết định SV 12/12 10:09; lý do (a) + (b); phạm vi: máy nhà + Azure
    (Oracle không có). (a) Run hiệu chuẩn lần 3 t01-s1 @ba2dbea: attacker nhận 0 phản hồi 429 (máy nhà 0 / 85 929
    request có log, build t01-s1@s1@ceiling-20261211T192809; Azure 0 / 85 940, build …T192842) → cơ chế AIMD không kích hoạt
    trên biến thể hiệu chuẩn. (b) `tests/test_aimd_429.py`: origin không trả 429 → chuỗi request, thời điểm gửi và chi phí
    THỰC (số request) không đổi, kể cả khi spec mang tốc độ giảm của một origin khác (c_max — biên — thì nhân 2). Run vòng
    2 có 429 = 0 (t01-s1, t01-s2, t02-s1, t04-s1, t04-s2) giữ nguyên; chạy lại t03-s1, t03-s2 (`exports/p4/round2/429_table`).
