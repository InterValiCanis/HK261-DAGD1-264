# Đặc tả 33b (c) trần R=40 + cắt ở B_max và (d) gán thời điểm fact — khai TRƯỚC khi chạy

SV duyệt 14/12 ~11:15 (mục QUYẾT ĐỊNH SV, điểm 2). Bổ sung sau pilot; không đổi thư viện vòng 2, GT, ngưỡng, 12 baseline.
Áp cho 24 run Auto-Recon (nguyenminhlinh/recon `da835ab1`, bản vá (a) `baselines/autorecon/`), 3 preset × 8 biến thể dev.
Không đổi sau khi đã có số đo; mọi sửa đổi = phiên bản mới của tệp này, ghi lý do.

## 0. Đơn vị và nguồn đếm (như `notes/baselines_spec.md`: 1 HTTP request = 1 truy vấn DNS = 1 probe cổng)

Mỗi đơn vị là một SỰ KIỆN có dấu thời gian; chuỗi đơn vị của run = hợp các nguồn dưới đây, sắp theo thời gian, không đếm trùng.

| loại | nguồn | sự kiện = 1 đơn vị |
|---|---|---|
| HTTP | access log Traefik (JSON, `StartUTC`) + access log dịch vụ giả 34a (crt.sh, CDX, RDAP) | mỗi request có IP nguồn = container Auto-Recon (mọi mã trạng thái, kể cả 4xx/429/5xx; HTTP và HTTPS) |
| DNS | sniffer (`D`, dấu thời gian kernel) phía mạng Auto-Recon, TRƯỚC DNAT | mỗi gói truy vấn UDP/TCP tới cổng 53 (gồm gói tới IP DNS cứng 8.8.x/1.1.1.1/76.76.19.19 đã chuyển hướng (b); gửi lại = gói mới = đơn vị mới) |
| probe cổng | log quyết định cổng 34c (conntrack NEW, NFLOG) | mỗi luồng MỚI (TCP SYN, UDP không phải 53, ICMP echo) TRỪ luồng TCP đã mang ≥ 1 request HTTP đếm ở dòng HTTP (luồng đó tính theo số request) |

Luồng bị cổng TỪ CHỐI (ngoài ROE) vẫn là đơn vị đã tiêu (công cụ đã gửi), ghi `deny` trong log cổng.

## (c) Trần tốc độ R = 40 tại cổng và cắt ở B_max = 10000

1. Tốc độ: cổng 34c giữ nhịp theo CỬA SỔ TRƯỢT: mọi khoảng (t − 1 s, t] chứa ≤ 40 đơn vị → mọi cửa sổ 1 s ≤ 41 (cùng ngưỡng
   kiểm như worker, dấu thời gian kernel). Vượt trần → GIỮ CHẬM (hàng đợi), không bỏ gói, không trả 429.
   (Bản 2, trước mọi run: bản 1 ghi "token bucket độ sâu 40" — sai, cho tới 80 đơn vị/1 s; test offline phát hiện.)
   Cơ chế cho request HTTP bên trong kết nối giữ sống (keep-alive, TLS): xem ĐIỂM MỞ 1 — chưa chạy khi SV chưa chọn.
2. Bộ đếm tích luỹ thời gian thực ở cổng (cùng định nghĩa §0). Khi đơn vị thứ B_max = 10000 được cho qua, tại t_cut:
   cổng chuyển sang TỪ CHỐI TẤT CẢ cho container (TCP RST / ICMP unreachable — thất bại nhanh, không treo), log `budget_exhausted`.
   KHÔNG giết container: Auto-Recon chỉ ghi đầu ra một lần lúc kết thúc, nên phải để công cụ tự kết thúc và ghi `result_*.json`.
3. Trần thời gian: timeout gốc của preset giữ nguyên (ffuf maxtime 600/1200/1800 s; Nuclei 10/20/30 phút mỗi tên). Trần cứng
   mỗi run = 3 h đồng hồ tường; chạm trần → dừng container, run ghi `no_output` (mọi chỉ số NA, vẫn hạch toán).
4. Gói đi sau t_cut (đã bị từ chối) ghi `over_budget`, không tính vào chi phí báo cáo và không sinh fact.
5. Kiểm hợp lệ mỗi run: 0 gói ra ngoài lab (sniffer + cổng), 0 gói rớt (kernel_drops = 0), vi phạm tốc độ = 0, không restart/OOM.

## (d) Gán thời điểm fact

Đầu ra Auto-Recon chuyển sang lược đồ fact (ánh xạ trong `exports/p7/legacy_runs.md`), chấm bằng bộ chấm chung GT v3.
Mỗi fact f trong đầu ra cuối được gán t_f = thời điểm của sự kiện log SỚM NHẤT đủ để sinh ra f ("gói đầu tiên sinh fact"):

| loại fact | sự kiện bằng chứng (nguồn, chỉ sự kiện của container Auto-Recon) |
|---|---|
| domain_dns N | min(trả lời NOERROR cho N trong log CoreDNS; phản hồi crt.sh/CDX giả có chứa N trong thân — access log dịch vụ giả + dữ liệu tĩnh của nó) |
| ip A (của N) | trả lời NOERROR bản ghi A của N (log CoreDNS; giá trị A lấy từ tệp zone tĩnh của biến thể) |
| service ip:port | SYN-ACK đầu tiên từ ip:port về container (log cổng, conntrack ESTABLISHED) |
| endpoint / exposure (URL u) | request đầu tiên tới u (chuẩn hoá URL bằng bộ chuẩn hoá chung) có mã ≠ 404 trong access log Traefik |
| technology (origin o) | request đầu tiên tới o có phản hồi (bất kỳ mã) trong access log Traefik; nếu fact đến từ Nuclei có `matched` = URL thì dùng request đầu tiên tới URL đó |

- Recall/precision/F1/cảnh báo tại B ∈ {1000, 2500, 5000, 10000}: t_B = dấu thời gian của đơn vị thứ B trong chuỗi §0; fact tính
  tại B nếu có trong đầu ra cuối VÀ t_f ≤ t_B. Run kết thúc với tổng < B → giá trị tại B = giá trị cuối run.
  Cảnh báo Suricata/Zeek/CRS tại B: các cảnh báo có thời điểm ≤ t_B.
- Fact không tìm được sự kiện bằng chứng → `unattributed`: chỉ tính ở mức chi phí toàn bộ (t_f = t_end), báo số lượng theo
  loại × preset. Nếu ở một preset > 20 % fact là `unattributed` → báo giá trị tại toàn bộ chi phí + NA cho các B, ghi lý do
  (đúng SỬA TASK 33).
- Đây là CẬN DƯỚI của thời điểm công cụ "biết" fact (công cụ có thể xử lý muộn hơn); ghi rõ trong báo cáo.

## ĐIỂM MỞ (cần SV chọn trước run thử)

1. Giữ nhịp request HTTP bên trong kết nối keep-alive/TLS (ffuf 80–120 luồng, Nuclei): ở L3 cổng chỉ thấy luồng mới, không thấy
   từng request trong TLS.
   - Phương án A (L3): token bucket chỉ trên luồng mới + DNS; request HTTP trong luồng đã mở KHÔNG bị giữ nhịp; đo và báo
     max HTTP/s thực tế như sai lệch.
   - Phương án B (L7, đề xuất): cổng chấm dứt TLS bằng CA lab (container Auto-Recon đã tin CA lab cho crt.sh giả), giữ nhịp từng
     request ≤ 40/s rồi chuyển tiếp tới Traefik; image proxy ghim digest; sai lệch: vân tay TLS/HTTP2 đổi, thêm một chặng.

## SỬA ĐỔI 14/12/2026 ~13:00 (QĐ SV ~12:10 điểm 2) — ĐIỂM MỞ 1 chốt Phương án B. Trước mọi run 33b.

1. Cổng có thêm tầng L7 (`src/reconf/gate/l7_proxy.py`, nhánh supp32-prep): chặn trong suốt (iptables REDIRECT) CHỈ các cặp
   (ip, cổng) thực sự nói HTTP/HTTPS trong hạ tầng lab: entrypoint của proxy, cổng tên `http*` của host phơi trực tiếp, dịch vụ
   giả 34a. Tập này tính từ manifest HẠ TẦNG của build (như compose/sniffer), không đưa cho công cụ. Cổng khác giữ ở L3.
   Lý do: proxy trong suốt nhận kết nối trước khi nối upstream; nếu chặn mọi cổng, quét cổng của công cụ thấy mọi cổng "mở".
2. HTTPS: cổng chấm dứt TLS bằng chính chứng chỉ CA lab của đích (`certs/<fqdn>.crt`) theo SNI; không SNI → chứng chỉ mặc định
   của endpoint; tên lạ → chứng chỉ mặc định tự ký (như Traefik với host lạ). Upstream: TLS kiểm bằng CA lab, cùng SNI.
   ALPN chỉ `http/1.1` (sai lệch: công cụ không dùng HTTP/2 qua cổng).
3. Giữ nhịp TỪNG request HTTP (cả trong keep-alive/TLS) bằng CÙNG bộ giới hạn cửa sổ trượt với L3 (≤ 40 trong mọi (t − 1 s, t]),
   cùng bộ đếm ngân sách. Request bị giữ chậm, không bỏ, không trả 429.
4. §0 sửa: nguồn đếm đơn vị HTTP = log quyết định của cổng L7 (mỗi request được cho qua = 1 đơn vị, dấu thời gian = lúc
   cho qua). Access log Traefik vẫn dùng cho bằng chứng (d) và kiểm chéo số request. Kết nối tới endpoint web KHÔNG mang request
   nào (vd probe của nmap -sV) = 1 đơn vị probe. Kết nối gửi byte không phải HTTP → đóng, log `error`, = 1 đơn vị probe.
   Phía lab, IP nguồn của mọi lưu lượng công cụ = IP của cổng trên range_net (SNAT/proxy); proxy/sniffer lọc theo IP này.
5. Cắt ở B_max với L7: sau khi cạn, mọi request kế tiếp → đóng kết nối ngay (thất bại nhanh), log `budget_exhausted`.
6. Kết nối treo giữa chừng: chờ tối đa 120 s cho request kế / phần còn lại của request, quá → đóng, log `TimeoutError`.
7. Test offline (không lab): tests/test_l7_gate.py 7 + tests/test_legacy_gate.py 11 = 18/18 đạt (khung HTTP: content-length,
   chunked, HEAD, 204, POST, đóng-kết-thúc; TLS + SNI + CA lab + ALPN; giữ nhịp ≤ 41/1 s trong một kết nối keep-alive; cắt
   ngân sách; ngoài ROE bị từ chối; probe không HTTP; byte không phải HTTP; treo → timeout).


## Sửa đổi 14/12/2026 (SV chat 19:38, hướng A) — bổ sung sau pilot
Run thử 1 (azure2, t01-s1 basic, supp32-prep dd7ae5a): Auto-Recon thoát sau ~1–2 s. Thư viện Amass v4.2.0 (resolve v0.6.21) gọi
`ClientSubnetCheck()` lúc khởi động: hỏi TXT `o-o.myaddr.l.google.com` tới từng resolver; CoreDNS lab trả REFUSED (Zeek: 3 truy vấn từ IP
attacker) → mọi resolver bị loại → `pkg/collector/domain/domain.go:259 log.Fatalf("Failed to create system: the system was unable to
build the pool of untrusted resolvers")` thoát CẢ tiến trình. Kiểm thành phần (`--network none`) tái hiện: rc=1 sau 0,8 s.
1. Hướng A: build của 33b (CHỈ do scripts/p33b_run.py tạo) thêm vùng CoreDNS `o-o.myaddr.l.google.com` với `@ TXT "<IP attacker/cổng
   của khe>"` (mô phỏng hành vi resolver công cộng, cùng cách giả lập dịch vụ Internet như 34a). Manifest, GT, thư viện, chính sách
   của đề tài KHÔNG đổi; build mặc định và build 34a không có vùng này. Không vá thêm Auto-Recon (không làm hướng B).
   Mã: supp32-prep 030f426 (`passive_plus_build.add_myaddr`, test), kiểm thành phần CoreDNS: TXT NOERROR aa, tên Internet khác vẫn REFUSED.
2. Giữ 3 bản sửa của 2328f94: DNS hệ thống của công cụ đi thẳng tới CoreDNS qua cổng (không qua DNS nhúng 127.0.0.11 của Docker,
   vốn do dockerd chuyển tiếp bằng root nên lọt khỏi NFQUEUE); barrier sniffer trước khi dừng cổng; setcap sau chown trong ảnh.
3. Run thử 2 là lần chạy lại DUY NHẤT; không đạt → ghi nhận C ("Auto-Recon không chạy được trong lab cô lập", nguyên nhân nguyên văn).

## Sửa đổi 14/12/2026 (SV chat ~21:05, chọn "D: sửa cổng, thử lần 3") — bổ sung sau pilot, đã xem dữ liệu lần thử 2
**Bảng quyết định hậu kiểm 33b** (mọi dòng đổi SAU khi xem dữ liệu chạy thử):
| thời điểm | quyết định | căn cứ đã xem |
|---|---|---|
| 14/12 19:38 | Hướng A: vùng CoreDNS `o-o.myaddr.l.google.com` TXT chỉ cho build 33b; không vá thêm công cụ | thử 1: Amass ECS → `log.Fatalf` |
| 14/12 21:05 | D: sửa cổng, thử lần 3 DUY NHẤT sau khi 32c/32d xong trên mọi máy; THAY điểm "không thử lần 3" của 19:38; (iii) tách (iii-a)/(iii-b) | thử 2: Auto-Recon chạy hết (rc=0, có output); lỗi ở cổng đo |

1. Lỗi (a) — rò ở giây cạn ngân sách. Thử 2: giây cắt có 549 gói trên bridge, các giây khác đều 40.
   Cơ chế: hàng gói xếp chờ NFQUEUE bị gắn nhãn DENY lúc cạn, nhưng `ESTABLISHED,RELATED → ACCEPT` đứng trước REJECT theo nhãn trong chain TOOL, nên gói UDP DNS của luồng đã có trả lời lọt ra.
   Sửa: REJECT theo nhãn DENY đứng TRƯỚC `-j BUDGET` và ESTABLISHED; bước nạp BUDGET kiểm mã trả về và ghi vào audit/tóm tắt.
   Test tái hiện: `tests/test_legacy_gate.py::test_a_old_rules_leak_at_budget_cut_reproduced` (bộ luật cũ lọt, > 41/1 s) và `test_a_new_rules_no_leak_at_budget_cut` (đúng B_max gói, ≤ 40/1 s kể cả giây cắt, 0 gói DENY ra dây, kể cả khi BUDGET không bao giờ nạp).
2. Lỗi (b) — chuyển hướng DNS sót. Thử 2: 5823 truy vấn tới IP cứng, sniffer thấy 3150 gói mang đích 8.8.x trên bridge.
   Cơ chế: nhiều gói cùng 5-tuple UDP xếp chờ NFQUEUE (mangle, trước nat) ở trạng thái conntrack NEW chưa xác nhận, nên một phần không được DNAT.
   Sửa (thiết kế, không còn NAT): các IP 8.8.8.8, 8.8.4.4, 1.1.1.1, 76.76.19.19 gắn vào `lo` của netns cổng. Bộ chuyển tiếp DNS của cổng (`src/reconf/gate/dns_fwd.py`, UDP + TCP) nhận truy vấn, giữ nhịp + ngân sách bằng Pacer chung với L3/L7, ghi `redirect` (đích gốc, qname), hỏi CoreDNS rồi trả nguyên văn; sau B_max trả REFUSED (không bịa dữ liệu).
   Lưới an toàn: gói công cụ mang đích IP cứng đi ra `eth0` → REJECT.
   Test: `test_b_hardcoded_resolver_never_on_bridge` (mọi nhãn/trạng thái) và `tests/test_dns_fwd.py::test_forwarder_burst_same_5tuple` (1 socket, 200 truy vấn dồn: 100% có trả lời, đúng B_max qua DNS lab, ≤ 40/1 s kể cả giây cắt, 0 truy vấn tới DNS lab sau B_max).
3. (iii) tách TRƯỚC thử 3 (nhãn "đã xem dữ liệu lần thử 2"):
   - (iii-a) kiểm thành phần `scripts/cc_33b.py`: harness `range/legacy/autorecon/cc33b` gọi đúng `domain.DomainOSINTSubfinder` và `link.GetURL` của Auto-Recon (không sửa công cụ) trong netns cổng. Đạt khi crt.sh và CDX giả trả 200 có dữ liệu, harness thu được tên miền con và URL.
   - (iii-b) trong run: mốc start/finish từng giai đoạn từ `docker logs -t` + chi phí cổng đã tiêu tại mốc. Không bắt buộc tới giai đoạn thụ động trong B_max; ghi đúng như đo.
4. Kiểm thành phần (a), (b), (iii-a) bằng kernel thật trên azure2 sau khi azure2 xong 32c/32d. Thử lần 3 DUY NHẤT (t01-s1, basic) sau khi 32c/32d xong trên mọi máy; báo (i), (ii), (iii-a), (iii-b), (iv), (v).
   Đạt → chờ SV "cho chạy" 24 run. Không đạt → C' ("Auto-Recon chạy hết trong lab nhưng 33b không đạt điều kiện đo do cổng"), dừng, không thử lần 4.
Mã: supp32-prep ec2e58f; test cổng + chuyển tiếp + giai đoạn + passive_plus: 52/52.

## Sửa đổi 15/12 ~10:00 (sau kiểm thành phần KHÔNG ĐẠT 03:40; SV duyệt sửa 15/12; đã xem dữ liệu)
1. **Nhịp.** Pacer giữ 40 đơn vị / 1,1 s (trước: 1,0 s). Gói lên dây trễ 1–23 ms so với thời điểm đặt chỗ, mỗi cụm một khác;
   hai cụm 40 gói cách nhau đúng 1,000 s nên lọt chung một cửa sổ 1 s (75 và 46 gói). Trần 40/1 s không đổi; thông lượng tối đa
   giảm còn ~36/s. Tiêu chí (b) của `cc_33b.py` thêm điều kiện ≤ 40 gói/1 s.
2. **Web của công cụ.** Luật nhận kết nối tới proxy L7 khớp theo đích 127.0.0.1 thay cho `-o lo`. Sau REDIRECT ở nat OUTPUT,
   bảng filter vẫn thấy giao diện ban đầu (eth0), nên luật cũ REJECT mọi kết nối web (l7.requests = 0 ở thử 1, thử 2 và
   kiểm 03:40). Đây là lỗi của CỔNG, không phải của Auto-Recon.
3. **Ngân sách.** Nhãn ALLOW được nhận trước chuỗi BUDGET, để gói đã được duyệt nhưng còn chờ lượt không bị chặn (199/200).
4. Kiểm: `scripts/cc33b_redirect.py` (kernel thật, container không mạng, vài giây) + 4 test offline tái hiện. Mã: bc8e9a6.

## Sửa đổi 15/12 ~10:10 (SV chat 08:45, sửa có hạn chót; đã xem dữ liệu)
1. **Một bộ gửi DNS.** Mọi truy vấn đi qua MỘT task gửi theo thứ tự lượt; nhịp tính tại lúc gói lên dây, không phải lúc đặt chỗ.
   Test offline tái hiện cụm 46/75 cũ, rồi kiểm ≤ 41 gói trong mọi cửa sổ trượt 1 s, kể cả khi vòng lặp bận.
2. **Cắt ngân sách sau khi gửi**, nên gói đã duyệt không bị chặn.
3. **Cổng 5432 đóng, trả RST.** `cc_33b.py` kiểm ECONNREFUSED. Không mô phỏng PostgreSQL hay đăng nhập "guest".
4. **Harness lưu stdout/stderr nguyên văn.**
5. Mã: supp32-prep fc9f2a4 (809 test đạt, 3 bỏ qua). Kiểm thành phần đạt (a), (b), (iii-a) thì mới thử lần 3, một lần duy nhất.
   Hạn chót 12:00 ngày 16/12: quá hạn hoặc một bước không đạt → ghi C' và dừng hẳn.

## Bảng quyết định hậu kiểm, SV 15/12 (dòng 1–4: 08:45, đã xem dữ liệu; dòng 5: ~11:00)
| # | quyết định | căn cứ đã xem |
|---|---|---|
| 1 | 33b: sửa cổng có hạn chót 12:00 16/12, thử lần 3 một lần duy nhất | kiểm thành phần 15/12 03:40 không đạt |
| 2 | 32d: chấp nhận 4 lượt lệch, khai 2 nguồn bất định phía lab, báo cáo ghi 68/72; 41 job đã rút trở lại supp32m. Đính chính 15/12 ~11:30: 68/72 chỉ là lần lặp `_r2`; gồm cả `_r1` là 138/144, 2 lượt lệch thêm cùng nguồn đã khai ở t03-s2 | `exports/p7/supp32d_compare.json` |
| 3 | Thứ tự: supp32m (gồm 41 job) trước, 32c B = 2500 (144 lượt) sau | 32c B = 1000 và 32d đã xong |
| 4 | Đưa kết quả best_fixed_dev theo bao đóng (36 f) vào báo cáo, dạng thăm dò | RESULT 36 |
| 5 | Gitea t05 ở trạng thái chưa cài, không ghi log request → mọi mục Gitea trung tính, vượt mốc 10% trung tính; SV chọn giữ nguyên 15/12 ~11:00, đã xem đầu ra bộ dựng GT (không xem kết quả trinh sát) | Ghi chú của bên thực thi: lúc SV quyết, GT held-out CHƯA dựng. Căn cứ thật là cấu hình image và mã nguồn Gitea (INSTALL_LOCK = false, router trang cài đặt); con số > 10% khi đó là dự báo, số đo ghi ở RESULT held-out |
| 6 | Sửa phép kiểm kill switch (TASK 37a mục 4a) SAU KHI thấy kết quả không đạt, 15/12: tìm lời từ chối `kill_switch` trong AuditLog thay vì policy_log; chấm lại offline trên dữ liệu cũ; SV duyệt ~11:55 thêm MỘT lượt kiểm mới bằng mã đã sửa. Bản không đạt gốc và bản chấm lại giữ nguyên | Lần gốc 15/12 11:25, phép kiểm `7b6b4e0`: không đạt vì đọc nhầm tệp log (policy_log chỉ ghi lần gọi đã chạy); Gateway vẫn dừng sau một lần gọi. Phép kiểm sau sửa: `55ca0f2`. Kết quả: `exports/kpi/safety_t37/` trên nhánh `results/azure4-safety-20261215` |
| 7 | 33b CHẾ ĐỘ NGUYÊN BẢN (33b-native), SV duyệt 15/12 ~12:05, SAU KHI xem kết quả thử 3; **chờ GVHD xác nhận**. Bỏ cắt ngân sách và ép nhịp 40/s chỉ ở chế độ này. Kết quả C' giữ nguyên | RESULT 33b-THỬ-3; đề cương NV2, NV8; LVTN Minh Linh đánh giá bằng chạy trọn preset basic/moderate |
| 8 | 33b-native: sửa CỔNG sau khi thấy bộ lượt 1, SV duyệt 15/12 ~14:00; **chờ GVHD xác nhận**. Cổng không còn tự kiểm chứng chỉ phía đích (`d88beb0`). Chạy lại đủ 16 lượt (bộ lượt 2). Bộ lượt 1 giữ nguyên, có cảnh báo đầu bảng (`37e8298`) | Bộ lượt 1: cổng làm rớt 596–7341 request HTTPS mỗi lượt ở 4/8 biến thể; luật hợp lệ khai trước không bắt được |
| 9 | 33b-native: vá một dòng đọc kết quả nmap trong Auto-Recon (`baselines/autorecon/nmap_lf.patch`) sau khi thấy bộ lượt 1, SV duyệt 15/12 ~14:00; **chờ GVHD xác nhận**. Ngoại lệ thứ hai sau bản vá allowlist Nuclei, không vá thêm gì khác | Bộ lượt 1: recall `service` = 0 ở 16/16 lượt vì mã tách XML theo `\r\n`, nmap trên Linux ghi `\n` |
| 10 | 33b-native bộ 2: sửa cổng lần hai (`655ee20`), SV duyệt 15/12 ~14:40; **chờ GVHD xác nhận**. Gói dò SYN thô của nmap tới cổng web không còn bị chuyển về proxy nội bộ; vẫn kiểm phạm vi và ghi log. Bộ lượt 1 CŨNG dính lỗi này (bị lỗi `\r\n` che mất) | Kiểm thành phần 15/12 14:14: mọi cổng web hiện `filtered` |
| 11 | 33b-native bộ 2: tiêu chí HTTPS của phép kiểm trước lượt đầu đổi từ "bằng nhau" thành (a) mọi trang cổng ghi đều có ở đích VÀ (b) lệch số request ≤ 0,5%, SV duyệt 15/12 ~14:40; **chờ GVHD xác nhận**. Lý do: Nuclei gửi lại sau 0,1 s, đích ghi một lần | Lần kiểm sạch 14:20: cổng 1899, đích 1897, 0 trang mất |
| 12 | 33b-native: 655ee20 là LẦN SỬA CUỐI. Lộ thêm lỗi cổng hay bộ đo thì dừng hẳn, báo cáo dùng bộ lượt 1 làm số tham khảo kèm danh sách lỗi đã biết (SV 15/12 ~14:40) | Các dòng 8–11 |
| 13 | 33b-native bộ 2: luật tường lửa trên máy azure4 chặn công cụ (10.10.250.5) tới IP máy host (10.10.0.1), SV duyệt 15/12 ~15:00; **chờ GVHD xác nhận**. KHÔNG sửa mã cổng hay Auto-Recon; là thực thi quy tắc chặn IP gateway đã duyệt 12/12 cho Gateway đề tài. Lệnh: `sudo iptables -w -I INPUT 1 -s 10.10.250.5/32 -d 10.10.0.1/32 -j DROP` | `allow_cidrs` 10.10.0.0/24 chứa 10.10.0.1 nên cổng sẽ cho qua. Dữ liệu đã có: 0 kết nối tới 10.10.0.1 ở 16 lượt bộ 1 (azure4) và 3 lần thử 33b (azure2) |
| 14 | 33b-native: HẠN CHẾ ĐÃ BIẾT A, không sửa (SV 15/12 ~14:47). Cổng ghi cả request mà đích không nhận được, khi đích từ chối bắt tay TLS cho tên đó. Số request vì vậy lấy từ bộ bắt gói và log đích, KHÔNG lấy từ log cổng | Bộ 1, t03-s2: cổng 4758, đích 965 request HTTPS (Caddy từ chối TLS cho các tên storage/objects-admin) |
| 15 | 33b-native: HẠN CHẾ ĐÃ BIẾT B, không sửa (SV 15/12 ~14:47). Request của nmap tới cổng không khai là web chỉ được cổng ghi ở mức kết nối, không ghi từng request; phạm vi IP vẫn được kiểm | Bộ 1, t01-s2: khoảng 25 request tới cổng riêng của Traefik |

## Kết thúc 33b (15/12 11:21)
Kiểm thành phần @fc9f2a4 đạt (a), (b), (iii-a). Thử lần 3 (t01-s1 basic) đạt (i), (ii), (iii-a), (v), KHÔNG đạt (iv): cổng 72 đơn vị/1 s, bộ bắt gói 40/1 s.
Ghi nhận C': "Auto-Recon chạy hết trong lab nhưng 33b không đạt điều kiện đo do cổng". Dừng hẳn, không chạy 24 lượt.
Phân tích sau khi xem dữ liệu, không đổi kết luận: số 72 gồm cả yêu cầu bị cổng từ chối sau khi cạn ngân sách; yêu cầu được cho qua tối đa 40/1 s.

## 33b-native (khai 15/12 ~12:10, TRƯỚC lượt native đầu tiên; quyết định hậu kiểm số 7)
Nhãn mọi kết quả: "33b-native, đối chứng lịch sử, không cùng ngân sách". Không đặt chung bảng xếp hạng với các chính sách có ngân sách B.
1. Máy azure4 (AMD, khác cấu hình): thời gian, CPU, RAM chỉ để tham khảo. 8 biến thể dev × {basic, moderate} = 16 lượt. Không held-out, không comprehensive.
2. Giữ: lab `--internal`; cổng giữ phạm vi và ghi mọi request; Nuclei chỉ allowlist ghim hash (info, tech|exposure); crt.sh/CDX/DNS giả như fc9f2a4; 5432 từ chối.
3. Bỏ: cắt B_max và ép nhịp. Trần 60 phút tính từ lúc công cụ bắt đầu. Quá trần: dừng công cụ, ghi "hết giờ". Auto-Recon chỉ ghi đầu ra lúc kết thúc, nên lượt hết giờ KHÔNG có đầu ra: recall/precision = NA, các số đo khác vẫn báo.
4. Vẫn còn sai lệch so với chạy trần: mọi request web qua proxy TLS của cổng (một chặng thêm, HTTP/1.1, viết bằng Python) nên nhịp thật có thể bị proxy giới hạn. Ghi nhịp đo được, không gọi là "tốc độ gốc của công cụ".
5. Lượt hợp lệ: 0 gói ra ngoài lab; cổng không cắt; bộ bắt gói rớt 0 gói; không restart/OOM. Không hợp lệ: dừng chuỗi, báo. Không chạy lại một lượt vì recall thấp.
6. Số đo: thời gian; request trên dây (bộ bắt gói: gói DNS, SYN, HTTP không mã hoá; HTTP trong TLS lấy từ log proxy của đích), KHÔNG tính request cổng từ chối; byte (Zeek); cảnh báo Suricata (range, ET/GPL), Zeek, CRS; CPU/RAM (docker stats 5 s, tách công cụ, cổng, lab); recall/precision theo GT v3 từng loại.
7. Ánh xạ đầu ra → fact (`scripts/ar_map.py`, supp32-prep 10b20d7), không đọc GT, dùng chung bộ chuẩn hoá với thư viện:
   - domain_dns: mọi tên miền con công cụ ghi, cộng tên NS/MX trong miền.
   - ip: mọi IP của từng tên. service: cổng nmap `open`, gán IP đầu tiên công cụ ghi cho tên đó.
   - technology: Wappalyzer và template Nuclei nhóm tech. Phân tích độ nhạy: thêm tên sản phẩm nmap.
   - endpoint: URL gốc sống, URL lịch sử (waybackurls) và URL Nuclei khớp. Công cụ không kiểm lại URL lịch sử; URL đã chết vẫn tính là dự đoán.
   - exposure: template Nuclei nhóm exposure, theo cùng luật với thư viện.
8. Lỗi phát hiện khi chuẩn bị: thử 1–3 KHÔNG gắn allowlist Nuclei vào container (thiếu `AR_NUCLEI_TEMPLATES`). Thử 2 và 3 bị cắt ngân sách trước bước Nuclei nên không ảnh hưởng số đo, nhưng nếu 24 lượt 33b đã chạy thì bước Nuclei có thể hỏng. Đã sửa; `scripts/cc_33n.py` kiểm bước này trước khi chạy lab.
9. Mốc giai đoạn (iii-b) trống ở thử 3 vì công cụ in `\r` trước mỗi dòng. Đã sửa bộ đọc, không chấm lại thử 3.

## 33b-native, BỘ LƯỢT 2 (khai 15/12 ~14:10, TRƯỚC lượt đầu của bộ 2; quyết định hậu kiểm 8 và 9)
1. Chỉ đổi hai thứ so với bộ 1: cổng `d88beb0` và `nmap_lf.patch`. Giữ nguyên preset, wordlist, allowlist, ánh xạ, bộ chấm, máy azure4, thứ tự (basic ×8 rồi moderate ×8) và điều kiện dừng.
2. Kiểm thành phần trước lượt đầu (`scripts/cc_33n_gate.py`, lab t01-s1, không phải lượt đo): số request HTTPS cổng ghi = số proxy đích ghi, tổng và theo từng tên; 0 lỗi chứng chỉ ở cổng; đọc được cổng mở từ nmap; 0 gói ra ngoài. Không đạt: không chạy lượt nào.
3. Lượt đầu (t01-s1 basic) phải có ít nhất một dịch vụ đọc từ nmap trong đầu ra; không có: dừng, báo.
4. Cân bằng HTTPS cổng/đích được tính và báo cho từng lượt; không dùng làm luật hợp lệ mới.
5. Báo bộ 2 là kết quả 33b-native, kèm một dòng so bộ 1 với bộ 2. Chênh lệch gồm cả hai lỗi và biến động giữa hai lần chạy, không tách riêng được từng lỗi.
6. **Trước lượt đầu: tường lửa (hậu kiểm 13).** `scripts/cc_33n_firewall.py` (supp32-prep 0508db4; cổng giữ nguyên 655ee20), container mang đúng IP công cụ, azure4 15/12:
   - Đối chứng, gỡ luật: nối được 10.10.0.1:22. Có luật: 0/65535 cổng TCP của 10.10.0.1 nối được.
   - Mục tiêu lab (5 cổng) nối được; DNS lab (10.10.0.53, không phải 10.10.0.1) phân giải đúng, có luật hay không đều như nhau.
   - Zeek ghi cả gói bị chặn (65.536 luồng), nên "0 kết nối tới 10.10.0.1" ở từng lượt là đo được.
   - Lần kiểm đầu báo không đạt ở mục DNS do lỗi bộ đọc gói của chính phép kiểm (Zeek ghi câu trả lời đúng); đã sửa kèm test rồi kiểm lại. Không liên quan cổng hay bộ đo.
   - Luật được kiểm còn nguyên trước và sau từng lượt; mất luật: dừng chuỗi.
7. Phép kiểm cổng (`cc_33n_gate.py`) đã đạt ~14:40 với cùng mã cổng và cùng ảnh, không chạy lại. Lộ sai lệch ngoài hậu kiểm 13–15: dừng hẳn, báo cáo dùng bộ lượt 1.
