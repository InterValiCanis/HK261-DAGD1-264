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
