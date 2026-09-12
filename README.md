# Adaptive Web Recon — Task 1: Systematic Survey

Khảo sát có hệ thống cho đề tài **Hệ thống trinh sát Web thích nghi theo ngân sách và dấu vết quan sát phục vụ kiểm thử bảo mật được ủy quyền**.

- **SV:** Nguyễn Đắc Nghĩa — 2312265 · **CBHD:** TS. Nguyễn An Khương (HCMUT)
- **Giai đoạn:** ĐACN GĐ1 · **Mốc:** M1 — scope/novelty freeze

Repo này hiện chỉ chứa phần khảo sát. Code, Cyber Range, thí nghiệm sẽ thêm ở các task sau.

## File

| File | Vai trò |
|---|---|
| [claim-evidence-matrix.md](claim-evidence-matrix.md) | **sản phẩm chính** — mỗi nguồn 1 dòng: claim / evidence / hạn chế |
| [reading-list.md](reading-list.md) | hàng đợi đọc theo 5 vùng, tick tiến độ |
| [scope-mapping.md](scope-mapping.md) | ánh xạ kỹ thuật recon → WSTG / ATT&CK / NIST |
| [notes/](notes/) | 1 file / nguồn, theo `notes/_TEMPLATE.md` |

## Quy trình cho mỗi nguồn

1. Có trong `reading-list.md` chưa? Chưa thì thêm.
2. Copy `notes/_TEMPLATE.md` → `notes/<ten-nguon>.md`.
3. Đọc và điền, kỹ nhất là **mục 5 — hạn chế/khoảng trống**: nguồn này có xét (a) ngân sách, (b) dấu vết quan sát, (c) ground-truth, (d) tái lập được không?
4. Thêm **đúng 1 dòng** vào `claim-evidence-matrix.md`.
5. Tick `reading-list.md`, commit: `survey: <ten-nguon>`.

## Khi nào coi là đủ để dừng survey

- [ ] Mỗi vùng trong 5 vùng có ≥ 3 nguồn đã đọc kỹ
- [ ] Snowball không còn ra nguồn mới đáng kể
- [ ] Viết được 1 đoạn khẳng định khoảng trống, mỗi vế đều có dòng matrix chống lưng
- [ ] `scope-mapping.md` phủ hết kỹ thuật recon định làm

Đủ 4 ô → viết RQ / novelty / threat model / ROE → chốt M1.
