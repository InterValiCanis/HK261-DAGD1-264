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
