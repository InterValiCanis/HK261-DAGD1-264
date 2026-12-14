# Audit mã 2 công cụ tiền nhiệm (TASK 33a, bổ sung sau pilot, SV duyệt 14/12)

**Phạm vi.** Đọc mã/cấu hình ở mức host, clone NGOÀI repo đề tài (`D:/legacy_repos/`); không chép mã vào repo, chỉ ghi URL +
commit. bigRecon: chỉ đọc, KHÔNG dựng, KHÔNG chạy, không giữ artifact (không LICENSE; SV chốt 14/12 09:17). Auto-Recon (MIT):
có dựng thử trong container `golang:1.24-alpine` ở mức host (chỉ tải module Go; không chạy nhị phân) để ghi lỗi cài đặt nguyên văn.
Mọi trích dẫn dưới đây là đường dẫn:dòng trong repo gốc tại commit ghi ở §0.

## 0. Định danh

| | Auto-Recon (Nguyễn Minh Linh) | bigRecon (Phạm Thành Công) |
|---|---|---|
| URL | https://github.com/nguyenminhlinh/recon | https://github.com/Ptchakra/bigRecon |
| commit (HEAD `main`) | `da835ab1a6032e04f5ca09b0be89c1c0646bcd79` | `89381979243cb2b5b79a3778a841b7a362e4524f` |
| ngày commit cuối | 2025-12-11 23:13 +0700 ("Docs: add img in readme"); commit mã cuối trước đó 2024-12 | 2024-04-25 16:08 +0700 |
| LICENSE | MIT (© 2024 Nguyễn Minh Linh) | **không có** → không giữ artifact, không dựng/chạy |
| ngôn ngữ / quy mô | Go 1.23 (`go.mod`), 59 tệp, ~2,6 nghìn dòng Go của tác giả (không tính `runner_naabu`/`output_ffuf` vendored) | Django 3.1.3 + Celery 5.0.2 + script bash, 1269 tệp (gồm nhị phân và mã công cụ bên thứ ba vendored) |

## 1. Auto-Recon

### 1.1 Cây module

```
main.go                      cờ -basic|-moderate|-comprehensive (đúng 1), -dash-board, -report, -filename; đối số = domain gốc
pkg/core/core.go             điều phối: 4 nguồn tên miền song song → khử trùng → 10 worker thu thông tin mỗi tên
pkg/collector/domain         DomainBruteForceHttp (ffuf vhost), DomainBruteForceDNS, DomainOSINTAmass, DomainOSINTSubfinder
pkg/collector/dns            Dig (miekg/dns), GetIP, DNS (MX/NS/SOA/TXT gốc), dải IP CDN (tải từ Internet)
pkg/collector/port           nmap -O -sV -top-ports 1000 (dự phòng: naabu SYN)
pkg/collector/tech           GET https:// rồi http://, title (goquery), wappalyzergo
pkg/collector/link           URL lịch sử: Wayback CDX, CommonCrawl index, VirusTotal (cần VT_API_KEY)
pkg/collector/vuln           Nuclei v3 SDK, nạp TOÀN BỘ template
pkg/collector/dir            ffuf dò thư mục — KHÔNG được gọi ở đâu (mã chết)
pkg/data/output              ghi <filename>.json, LaTeX (tuỳ chọn)
pkg/utils                    ffuf v2 nhúng (ffuf.go), naabu runner vendored, đọc wordlist
pkg/data/input               wordlist + cấu hình amass/subfinder + dashboard Grafana
```

### 1.2 Công cụ tích hợp và phiên bản (từ `go.mod`; nhúng dạng thư viện, không gọi nhị phân ngoài trừ nmap)

| công cụ | phiên bản ghim | dùng ở |
|---|---|---|
| owasp-amass/amass | v4.2.0 (config v0.1.5, asset-db v0.3.5) | `domain.go` DomainOSINTAmass, `datasrcs.GetAllSources` |
| projectdiscovery/subfinder | v2.6.6 | `domain.go` DomainOSINTSubfinder (Threads 10, Timeout 30 s, MaxEnumerationTime 10 phút) |
| ffuf/ffuf | v2.1.0 | `utils/ffuf.go` (vhost: header `Host: FUZZ.<domain>`, lọc theo cỡ phản hồi của tên ngẫu nhiên `abcdefghiklm.<domain>`) |
| miekg/dns | v1.1.59 | `dns.go` Dig — **resolver cứng 8.8.4.4 (lần 2: 8.8.8.8)** |
| projectdiscovery/naabu | v2.3.1 | `port.go` dự phòng khi không có nmap (SYN, cổng mặc định) |
| nmap | **không ghim** (nhị phân hệ thống, README: "Nmap installed") | `port.go`: `nmap -O -sV -top-ports 1000 -oX …` |
| projectdiscovery/wappalyzergo | v0.1.18 | `tech.go` |
| PuerkitoBio/goquery | v1.10.0 | `tech.go` title |
| projectdiscovery/nuclei | v3.3.4 (SDK `nuclei/v3/lib`) | `vuln.go` |
| waybackurls (logic chép lại) | — | `link.go` (theo SOURCE.md: tomnomnom/waybackurls) |
| Grafana, Overleaf | ngoài | chỉ khi `-dash-board` / `-report` — không dùng |

### 1.3 Wordlist (trong `pkg/data/input`, bản sao SecLists không ghim commit)

| tệp | dòng | dùng |
|---|---|---|
| subdomains-top1mil-20000.txt | 20 000 | preset basic: brute DNS + brute vhost |
| subdomains-top1mil-110000.txt | 114 606 | preset moderate |
| combined_subdomains_653919.txt | 653 919 | preset comprehensive |
| subdomains-top1mil-5000.txt, namelist.txt (151 265), n0kovo_subdomains_3000000.txt, common.txt (4 734) | — | không tham chiếu trong mã (common.txt chỉ có ý nghĩa với module dir không được gọi) |
| resolvers.txt | 3 (8.8.8.8, 1.1.1.1, 76.76.19.19) | amass (`DomainOSINTAmass.yaml` options.resolvers) |

### 1.4 Preset (đúng như mã, `core.go`, `domain.go`, `link.go`, `vuln.go`)

Ba preset CHẠY CÙNG MỘT TẬP BƯỚC; chỉ khác wordlist, số luồng ffuf và các timeout:

| tham số | basic | moderate | comprehensive |
|---|---|---|---|
| wordlist brute DNS + vhost | top1mil-20000 | top1mil-110000 (114 606) | combined 653 919 |
| brute DNS (`DomainBruteForceDNS`) | 100 goroutine, không giới hạn tốc độ/thời gian | như basic | như basic |
| brute vhost ffuf: luồng / maxtime | 80 / 600 s | 100 / 1200 s | 120 / 1800 s |
| amass enum timeout | 10 phút | 20 phút | 30 phút |
| subfinder | 10 luồng, tối đa 10 phút | như basic | như basic |
| quét cổng mỗi tên có IP không thuộc CDN | nmap -O -sV top-1000 | như basic | như basic |
| HTTP probe + wappalyzer + title mỗi tên | https rồi http | như basic | như basic |
| Wayback / CommonCrawl / VT mỗi tên có web | timeout Wayback 10 phút | 20 phút | 30 phút |
| Nuclei mỗi tên có web | toàn bộ template, timeout 10 phút | 20 phút | 30 phút |
| dò thư mục/tệp | **không có** | không có | không có |

Luồng: 4 nguồn tên (vhost brute, DNS brute, amass, subfinder) đổ vào một kênh, khử trùng (chữ thường) → 10 worker: mỗi tên
`Dig A @8.8.4.4` → nếu IP không thuộc dải CDN thì nmap; song song `HttpAndHttps` → nếu có web: đẩy sang Nuclei + lấy URL lịch sử.
Tên trả cùng IP với `abcdefghiklm.<domain>` (wildcard) bị bỏ. `HasRootPrivilege()` luôn trả true (nmap -O cần quyền raw socket).

### 1.5 Đầu vào / đầu ra

- Vào: `recon -<preset> <domain>`; thư mục làm việc = cwd (đọc `pkg/data/input/*`).
- Ra: **`<filename>.json`**, mặc định `result_<domain>_<preset>.json` (`main.go`, `output.FileJson`) — README ghi
  `list_domain.json` nhưng mã không ghi tên đó. Lược đồ (`pkg/data/type/data.go`): `{<domain>: {mxrecords, nsrecords, soarecords,
  txtrecords, vulnerability{host:[…]}, subdomain{<tên>: {namesubdomain, ips[], portsandservice{port: "Port:…/tcp State:… Service:…
  Version:…"}, os[], web{<url>: {technologydetails{tên: AppInfo}, link[], status, title}}, cname[], flagvulnerability}}}}`.
- Đầu ra chỉ ghi MỘT LẦN cuối run, **không có dấu thời gian theo fact** → quy fact theo thời điểm cho các mức B phải dựa vào log
  mạng (sniffer/cổng 34c), không dựa vào đầu ra (xem §4).

### 1.6 Bước cần Internet (trong lab: bị cổng 34c từ chối hoặc chuyển về dịch vụ giả 34a)

| bước | đích | xử lý trong lab |
|---|---|---|
| mọi truy vấn DNS của Dig/GetIP | UDP 53 tới **8.8.4.4 / 8.8.8.8 cứng** | cổng 34c phải chuyển hướng (DNAT) về CoreDNS lab — nếu không, brute DNS/phân giải trả rỗng toàn bộ |
| TXT gốc (`net.LookupTXT`) | resolver hệ thống | resolv.conf của container = CoreDNS lab |
| amass resolvers | 8.8.8.8, 1.1.1.1, 76.76.19.19 | như trên (DNAT) |
| dải IP CDN | cloudflare.com, my.imperva.com, ip-ranges.amazonaws.com, api.gcore.com, api.fastly.com, gstatic.com | từ chối → danh sách rỗng (mã chịu lỗi, thử lại 1 lần) → mọi IP lab coi là không-CDN |
| subfinder nguồn thụ động | crt.sh (postgres 5432 trước, rồi HTTPS), web.archive.org, và các nguồn khác | crt.sh + Wayback → dịch vụ giả 34a; nguồn cần API key để trống; còn lại từ chối |
| amass `GetAllSources` | hàng chục nguồn thụ động | như trên |
| Wayback (`link.go`) | **http**://web.archive.org/cdx/search/cdx?url=<tên>/*&output=json&collapse=urlkey (không `fl` → cột mặc định, dùng cột 2–3) | dịch vụ CDX giả phải nghe cả HTTP:80 và trả bộ cột CDX mặc định |
| CommonCrawl | http://index.commoncrawl.org/CC-MAIN-2018-22-index | từ chối → rỗng |
| VirusTotal | chỉ khi có `VT_API_KEY` | không đặt → bỏ qua |
| Nuclei SDK | GitHub (cài/cập nhật template), máy chủ interactsh (oast.*) | phải tắt (xem 1.7) |

### 1.7 Bước vuln/exploit (phải loại/thay)

- `vuln.go`: `ne.GlobalLoadAllTemplates()` + `TemplateFilters{}` rỗng → **chạy toàn bộ template Nuclei, mọi mức nghiêm trọng**
  (gồm CVE/exploit). Vi phạm quy tắc 2 và TASK 33 → theo 33b phải thay bằng allowlist info + `-ni` + tắt cập nhật template.
- Không thể đạt điều đó chỉ bằng cấu hình: SDK không đọc cờ CLI; `-ni`/allowlist/tắt cập nhật phải truyền qua tuỳ chọn SDK trong mã.
- **Rủi ro treo:** nếu engine Nuclei khởi tạo lỗi (vd không tải được template khi không có Internet), `ScanVulnerability` return sớm,
  không ai ghi `listScanVuln[tên]`, và `InformationOfAllSubDomain` lặp `sleep 10s` mãi chờ khoá đó (`core.go`) → run không bao giờ
  kết thúc. Vì vậy "để nguyên, cổng chặn tải template" KHÔNG dùng được.
- Không có brute-force đăng nhập, không module exploit khác.

### 1.8 Nút thắt (từ mã)

- Brute DNS 100 goroutine không giới hạn tốc độ và không timeout: số truy vấn = cỡ wordlist (+1 truy vấn wildcard) → với R = 40/s,
  basic ≈ 8,5 phút, moderate ≈ 48 phút, comprehensive ≈ 4,5 giờ chỉ riêng bước này.
- ffuf vhost 80–120 luồng không giới hạn tốc độ; dừng ở maxtime (600/1200/1800 s) hoặc hết wordlist.
- nmap -O -sV top-1000 cho MỖI tên có IP (không khử trùng theo IP) → lặp quét cùng IP nhiều lần nếu nhiều tên cùng IP.
- Nuclei: timeout mỗi tên 10–30 phút; worker chờ kết quả Nuclei theo chu kỳ 10 s.
- `ScanInfoDomain` chỉ kết thúc khi cả 4 nguồn tên báo xong (amass tới timeout 10–30 phút).

### 1.9 Dựng thử (nguyên văn, 14/12 máy nhà)

Môi trường: `golang:1.24-alpine` (go1.24.13 linux/amd64; go.mod yêu cầu go 1.23.0), mã mount chỉ đọc, chép sang thư mục tạm,
`go build -o /out/recon .` (README: `go mod tidy` rồi `go build .`). Module tải từ proxy Go ở mức host, không chạy nhị phân.

1. Không CGO (image không có gcc) — **thất bại**, exit 1:
   ```
   # github.com/google/gopacket/pcap
   /go/pkg/mod/github.com/google/gopacket@v1.1.19/pcap/pcap.go:30:22: undefined: pcapErrorNotActivated
   /go/pkg/mod/github.com/google/gopacket@v1.1.19/pcap/pcap.go:52:17: undefined: pcapTPtr
   /go/pkg/mod/github.com/google/gopacket@v1.1.19/pcap/pcap.go:64:10: undefined: pcapPkthdr
   …
   /go/pkg/mod/github.com/google/gopacket@v1.1.19/pcap/pcap.go:271:33: too many errors
   ```
   Nguyên nhân: naabu (vendored `runner_naabu`) kéo `gopacket/pcap` cần CGO + libpcap; README không nêu phụ thuộc này.
2. `apk add gcc musl-dev libpcap-dev` + `CGO_ENABLED=1 go build` — **thành công**, exit 0; nhị phân 137 740 128 byte,
   sha256 `92485eb1153adef5b5a5906e9b290ab589f4afcc3ca08a15613010da102bac63` (giữ ngoài repo; image 33b sẽ dựng lại từ
   Dockerfile ghim digest). `go.sum` đủ, không cần `go mod tidy`.
3. Phụ thuộc chạy (không do go build cung cấp): `nmap` (không có thì rơi về naabu SYN), quyền raw socket, thư mục làm việc phải
   là gốc repo (đường dẫn `pkg/data/input/*` tính từ cwd). Chưa chạy nhị phân (33b chỉ chạy trong lab sau 34a/34c).

## 2. bigRecon (chỉ đọc)

### 2.1 Cây module

```
bigRecon/            Django project: settings, celery, tasks.py (1075 dòng: toàn bộ pipeline quét)
startScan/ targetApp/ scanEngine/ dashboard/ notification/ signatures/   app Django (UI, mô hình, API)
tools/               script bash (get_subdomain.sh, do_masscan.sh, get_dirs.sh, get_urls.sh, takeover.sh, jaeles.sh),
                     mã vendored (Sublist3r, dirsearch, masscan, massdns, jaeles signatures), NHỊ PHÂN commit sẵn (amass, xray,
                     crawlergo zip, aquatone), tools/xray/ca.key (khoá riêng CA của xray, commit công khai)
custom-poc/          jaeles-generic.yaml, nuclei-generic.yaml (PoC tuỳ biến)
vulscan/nuclei.txt   danh sách template
fixtures/default_scan_engines.yaml   3 scan engine
Dockerfile, docker-compose.yml       ubuntu:22.04 + go1.21.4; postgres:12.3-alpine, redis:alpine, web, celery, celery-beat
```

### 2.2 Công cụ và phiên bản (Dockerfile; hầu hết **`@latest`, không ghim** → không tái lập được bit-cho-bit)

assetfinder, hakrawler, cf-check, gau, jaeles, httpx, nuclei **v2** (`nuclei/v2/cmd/nuclei@latest` + `nuclei -update-templates`),
naabu, ffuf v2 — đều `@latest`; subfinder ghim commit `221eee8e0891c1bdae1228eb7068aa7b033d8483`; Go 1.21.4; nmap từ apt;
pip `aiodnsbrute` (không ghim) + `requirements.txt` (Django 3.1.3, celery 5.0.2, …); amass, xray, massdns, masscan, Sublist3r,
dirsearch: nhị phân/mã commit trong `tools/` (không rõ phiên bản). Không dựng → không có lỗi cài đặt nguyên văn; nhận xét rủi ro
(chưa kiểm): `go install …@latest` với Go 1.21.4 dễ lỗi khi module mới yêu cầu Go mới hơn.

### 2.3 Wordlist

`tools/wordlist/default_wordlist/deepmagic.com-prefixes-top50000.txt` (50 000, amass active brute + aiodnsbrute), `editwl.txt`
(169 305), `full.txt` (122 425), `merge.txt` (172 425); `tools/dirsearch/db/dicc.txt` (6 564, dò thư mục mặc định).

### 2.4 Scan engine (fixtures/default_scan_engines.yaml) — 3 engine, cùng `yaml_configuration`

| engine | subdomain | dir_file | port | fetch_url | vuln |
|---|---|---|---|---|---|
| Full Scan | ✓ | ✓ | ✓ | ✓ | ✓ |
| Recon Only | ✓ | – | ✓ | ✓ | – |
| Domain Only | – | ✓ | ✓ | ✓ | ✓ |

Tham số chung: subdomain `uses_tool: [all]` = amass-active (brute, deepmagic 50k) + amass-passive + assetfinder + sublist3r +
subfinder, thread 10; luôn thêm `aiodnsbrute -t 3000` với resolver 8.8.8.8/8.8.4.4 (`google.txt`); phân giải `massdns -s 5000`
qua 8.8.8.8/8.8.4.4; cổng: `ports: [top-100]` → `nmap -sV --top-ports 100 -Pn -sT --open --max-rate 5000` (masscan có script
nhưng nmap là đường đang dùng); dir_file: `ffuf -D -e php,asp,aspx,txt,conf,db,sql,json -mc 200,403,405,500,401,400 -ac -se`,
dicc.txt, thread 100; fetch_url: `gau -providers wayback` + `hakrawler` → httpx; vuln: `template: [all]`, `severity: [all]`,
concurrent 10.

### 2.5 Bước cần Internet

Tải dải IP Cloudflare (`get_cloudflare_ips`), subfinder/amass passive/assetfinder/sublist3r, aiodnsbrute & massdns qua 8.8.8.8/8.8.4.4,
gau (Wayback), `nuclei -update-templates`/`httpx -up`/`naabu -up` lúc dựng, thông báo Telegram (`send_telegram_notification`).

### 2.6 Bước vuln/exploit (loại toàn bộ)

jaeles (`doJaelesScan`, `doJaelesScanTarget`, signatures DB), xray webscan (`config.yaml`: sqldet gồm time-based, cmd-injection,
path-traversal, xxe, ssrf, upload, **brute-force đăng nhập** với từ điển TOP10/TOP100, max_qps 500), crawlergo + xray,
custom-poc, nuclei toàn bộ template mọi mức, takeover.sh (subjack). Ngoài phạm vi ROE của đề tài.

## 3. So với `workflow_reproduced` (#4) và PROFILES `historical_*` của v1

| khía cạnh | mã Auto-Recon | mã bigRecon | `workflow_reproduced` (#4) | v1 `historical_*` | đánh giá |
|---|---|---|---|---|---|
| thụ động | subfinder + amass (nhiều nguồn) | subfinder, amass passive, assetfinder, sublist3r | `ct_log_query`, `passive_dns` | — | khớp chức năng; lab chỉ có CT/PDNS giả |
| brute DNS | 20k/115k/654k theo preset, resolver 8.8.4.4 | amass active deepmagic 50k + aiodnsbrute 50k | `dns_brute_large` (2 000 dòng) | — | **lệch quy mô** (wordlist #4 nhỏ hơn 10–300 lần) |
| vhost | ffuf `Host: FUZZ.<domain>`, cùng wordlist subdomain | không có | `vhost_enum` (100 dòng) | — | khớp chức năng (nguồn: Linh); lệch quy mô |
| cổng | nmap -O -sV top-1000 mọi preset | nmap -sV top-100 -sT | `ports_top1000` | basic `80,443`; moderate TOP20; comprehensive TOP100 | #4 khớp Linh; **`historical_*` LỆCH mã Linh** (mã quét top-1000 ở cả 3 preset) và giống bigRecon top-100 hơn |
| HTTP probe/tech | GET https/http + wappalyzergo | httpx + aquatone | `http_probe`, `tech_fingerprint` | có | khớp chức năng |
| crawl | **không có** (chỉ URL lịch sử Wayback/CC/VT) | hakrawler + gau | `crawl_deep` | — | #4 lấy từ bigRecon, không từ Linh |
| dò nội dung | **không có** (module dir không gọi) | ffuf dicc.txt + 8 đuôi | `cd_generic` | moderate/comprehensive `content_discovery_ext`, comprehensive thêm `BIGRECON_EXT` | `historical_*` gán dò nội dung cho preset Linh — **lệch mã Linh**; đuôi mở rộng lấy từ bigRecon |
| tốc độ | không giới hạn (100 goroutine DNS, 80–120 luồng ffuf) | max-rate 5000, aiodnsbrute 3000 luồng | R = 40/s qua Gateway | 300/phút (5/s) | `historical_*` 5/s không có trong mã cả hai |
| Nuclei | v3, toàn bộ template | v2, toàn bộ template | allowlist info (`nuclei_tech`, `nuclei_exposure_info`), -ni | toàn bộ template đã pin trong range | sai lệch có chủ đích theo ROE |
| OS detection | nmap -O | không | không | — | bỏ (không có action tương đương) |

Kết luận: `workflow_reproduced` là hợp tập chức năng của hai công cụ, đúng như khai trong crosswalk (30g). Các profile
`historical_basic/moderate/comprehensive` của v1 **không phản ánh đúng mã Auto-Recon**: phân biệt preset bằng cổng và dò nội dung,
trong khi mã thật phân biệt bằng cỡ wordlist brute subdomain (20k/115k/654k), luồng ffuf và timeout; quét top-1000 + OS ở cả 3 preset;
không dò nội dung. Vì vậy baseline lịch sử 33b phải chạy chính mã Auto-Recon, không dùng `historical_*` của v1 làm đại diện.

## 4. Hệ quả cho 33b (cần SV quyết trước khi chạy)

1. **Nuclei**: cần một bản vá tối thiểu cho `pkg/collector/vuln/vuln.go` ở clone NGOÀI repo (thay `GlobalLoadAllTemplates` bằng
   nạp đúng các template allowlist đã ghim hash, tắt interactsh, tắt cập nhật template); lưu bản vá (chỉ dòng của đề tài) + hash
   trong repo, ghi là sai lệch. Không vá thì hoặc vi phạm ROE (toàn bộ template), hoặc treo vĩnh viễn (engine lỗi → chờ mãi).
2. **DNS cứng 8.8.4.4/8.8.8.8**: cổng 34c chuyển hướng UDP/TCP 53 tới các IP resolver công khai về CoreDNS lab (gói không rời lab,
   ghi log quyết định "redirect"). Không làm thì DNS brute/phân giải rỗng → baseline vô nghĩa.
3. **Tốc độ**: công cụ không có giới hạn tốc độ; cổng 34c áp trần R = 40 sự kiện/s (cùng trần với chính sách của đề tài, "cùng
   traffic budget") — làm chậm run, không đổi mã. Ước lượng thời gian một run bị chặn dưới bởi brute DNS: basic ≈ 20–30 phút,
   moderate ≈ 1–1,5 giờ, comprehensive ≈ 5 giờ → 24 run ≈ 8×(0,5 + 1,25 + 5) ≈ **54 giờ máy** (sẽ báo lại khi có ước lượng đo).
4. **Quy fact theo thời điểm**: đầu ra không có dấu thời gian → fact quy về thời điểm gói tin đầu tiên tạo ra fact đó trong log
   cổng/sniffer (tên: phản hồi DNS dương đầu tiên; cổng: SYN-ACK đầu tiên; URL/công nghệ: phản hồi HTTP đầu tiên tới origin/đường
   dẫn đó). Nếu không quy được một loại fact → NA ở các B cho loại đó, báo giá trị toàn chi phí.
5. Dịch vụ CDX giả phải phục vụ cả `http://web.archive.org` (Auto-Recon) lẫn HTTPS (subfinder), và bộ cột CDX mặc định khi không
   có `fl` (Auto-Recon đọc cột 2 = timestamp, cột 3 = original).
6. Container cần nmap (ghim phiên bản theo image) và CAP_NET_RAW (nmap -O, SYN); chạy không cờ `-dash-board`/`-report`.
