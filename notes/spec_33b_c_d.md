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
