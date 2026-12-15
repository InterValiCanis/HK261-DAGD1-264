# Bản vá tối thiểu Auto-Recon cho lab (TASK 33b (a), SV duyệt 14/12 ~11:15)

Nguồn: https://github.com/nguyenminhlinh/recon @ `da835ab1a6032e04f5ca09b0be89c1c0646bcd79` (MIT). Mã KHÔNG chép vào repo;
chỉ lưu bản vá `vuln_allowlist.patch` (áp ở clone ngoài repo: `git apply`).

| mục | sha256 |
|---|---|
| `pkg/collector/vuln/vuln.go` gốc | `36b000e1f8244ed3074000e00ab4b9d9fc15cb5f97b1a489e0bedce340fa45d4` |
| `pkg/collector/vuln/vuln.go` sau vá (LF) | `978df3682d2082f4b356dbf86e1d6ef13ff65a971ea8c3355d8c0dfbfe06b4f8` |
| `vuln_allowlist.patch` | `1d8a4f5bd81b35720d9f16681962305d79fa29a9a526ab2ad53573e2f6eedda8` |
| allowlist Nuclei dùng chung với thư viện (`exports/p4/nuclei_allowlist.json` @8c5fa25) | `e4a3202cb69ac0dfd782affc408f2c0de7c6f445f529189505cc3cd03a6bd3ed` |
| nhị phân dựng thử (golang:1.24-alpine, go1.24.13, CGO + libpcap-dev; chỉ dựng, KHÔNG chạy) | `434e32db050a7d75916ae36e20257604b04c17827ea7cc38cb69e9953e7b299b` |

Thay đổi (chỉ `vuln.go`):
1. Bỏ `GlobalLoadAllTemplates()` + `TemplateFilters{}` rỗng (toàn bộ template, mọi mức nghiêm trọng).
2. Chỉ nạp template từ thư mục `AR_NUCLEI_TEMPLATES` (mount chỉ đọc = `nuclei-allow/{tech,exposure}`: 581 + 381 template
   nuclei-templates v10.5.4, đúng allowlist ghim hash của thư viện), lọc `severity=info`, loại 12 tag cấm của thư viện.
3. `DisableUpdateCheck()`: không tải/cập nhật template.

Sai lệch so với công cụ gốc và so với Nuclei của thư viện (ghi vào báo cáo):
- Tập template: toàn bộ → allowlist info tech|exposure (giống chính sách của đề tài).
- `-ni`: SDK v3.3.4 chế độ thread-safe KHÔNG cho đặt tuỳ chọn interactsh (`ErrOptionsNotSupported`). Interactsh khởi tạo lười
  (chỉ khi template dùng URL OAST); 0/962 template allowlist dùng `{{interactsh-url}}` (một template `interactsh-server` chỉ là
  vân tay công nghệ) → không có lưu lượng OAST; cổng 34c chặn mọi đích ngoài lab.
- SDK luôn gọi kiểm phiên bản `https://api.pdtm.sh/api/v1/tools/nuclei` (`installer.NucleiSDKVersionCheck`, không tắt được
  bằng tuỳ chọn): trong lab truy vấn DNS tên này bị CoreDNS từ chối (không có zone, không forward) → không gói nào ra ngoài;
  truy vấn đó tính 1 đơn vị DNS và ghi `deny`.
- Rủi ro treo của mã gốc (engine khởi tạo lỗi → kênh không được tiêu thụ) KHÔNG sửa (vá tối thiểu); nếu xảy ra → trần cứng 3 h.

# Bản vá thứ hai: đọc kết quả nmap trên Linux (SV duyệt 15/12 ~14:00, sau khi thấy 33b-native bộ lượt 1)

| mục | sha256 |
|---|---|
| `pkg/collector/port/port.go` gốc | `c3760396deb0d8d18c7d34201856deff535712019b3a9dae8c0a3995c3143199` |
| `pkg/collector/port/port.go` sau vá (LF) | `86d3a4bf5ccaaa4e0c5d89796e3ac9361a96bc3af56b9e19c26e53eb54ac65ca` |
| `nmap_lf.patch` | `7c17bb297824f71ac3ffe1ddb1bbc55bc815ef4008ec688d4fcdbe85e2d74427` |

Thay đổi: MỘT dòng (port.go:122). Mã gốc tách tệp XML của nmap theo `\r\n`; nmap trên Linux ghi `\n`, nên cả tệp thành một dòng và mọi
cổng/dịch vụ bị mất. Bản vá chấp nhận cả hai kiểu xuống dòng. Không đổi lệnh nmap, thứ tự bước, wordlist hay preset.
```diff
-			for _, instance := range strings.Split(instances, "\r\n") {
+			for _, instance := range strings.Split(strings.ReplaceAll(instances, "\r\n", "\n"), "\n") {
```
