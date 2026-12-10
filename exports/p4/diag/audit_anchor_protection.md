# OE-02: Cơ chế neo AuditLog và bảo vệ file neo

## Cơ chế

| thành phần | vị trí | ai ghi | mount vào container? |
|---|---|---|---|
| Chuỗi băm quyết định của run P4 (`AuditLog`, mỗi dòng `prev_hash` + `entry_hash`) | `exports/p4/<v>/lib_audit.jsonl` | tiến trình host `p4_run.run_library` → `runner.run_policy(audit=...)` | không |
| File neo (append-only theo quy ước): mỗi run ghi `{run_id, audit, head, n_entries, at}` | `anchors/audit_anchors.jsonl` | tiến trình host, **sau** run (`AuditLog.anchor`); GĐ1: `baselines/runner.py` | không |
| Kiểm | `AuditLog.verify_with_anchor()`; `scripts/p4_extract.py` ghi `audit_verified` = ok/SAI/khong_co vào CSV | host | — |

Có từ commit P8 (`feat(range-v2): effective-rate logging, ...`). Các run P4 trước đó không có AuditLog nên CSV ghi `khong_co`, không ghi giả là đã kiểm.

## Worker có quyền ghi file neo không? KHÔNG

- Worker (`scripts/attack_worker.py`) chạy trong container attacker. Container này có đúng 2 mount: `scripts/` → `/w` (**ro**) và `build/<v>/attack` → `/o` (rw).
- Các container khác có mount rw:
  - sniffer: `build/<v>/attack`;
  - oracle GT: `build/<v>/oracle`;
  - compose: các thư mục con `./...` của `build/<v>`.
- Nuclei chỉ mount template và hosts, cả hai đều `:ro`.
- Không container nào được mount `anchors/` hay `exports/`.
- Mã chạy trong container không import `AuditLog` và không biết đường dẫn file neo. Các file đó là `attack_worker`, `gt_oracle_worker`, `labhttp`, `bridge_sniffer`.

Không cần sửa gì.

## Bằng chứng

`tests/test_anchor_protection.py` gồm 5 test:

1. **Mount tĩnh của Lab:** bắt mọi lệnh `docker run` của Lab (sink, health, attacker, sniffer) và của Nuclei. Kiểm:
   - không mount nào trỏ vào `anchors/` hay `exports/`;
   - `scripts/` luôn ở chế độ `:ro`;
   - mọi mount rw nằm dưới `build/`;
   - attacker có đúng `{/w:ro, /o:rw}`.
2. **Container oracle:** kiểm như mục 1.
3. **Volume compose:** đều nằm dưới thư mục build, không chứa `anchors/` hay `exports/`, không mount docker socket.
4. **Mã trong container:** không tham chiếu AuditLog hay đường dẫn neo.
5. **Docker thật:** container dùng đúng mount của attacker cho kết quả:
   - ghi `/w` thất bại với EROFS (errno 30);
   - quét toàn bộ filesystem không thấy `audit_anchors.jsonl`;
   - ghi `/o` được.

## Giới hạn (giữ nguyên mô hình đe doạ trong `audit.py`)

Kẻ có toàn quyền trên **máy host** vẫn sửa được cả audit lẫn file neo. Neo ra ngoài máy là `git push` của `anchors/audit_anchors.jsonl` cùng commit kết quả, đã có cho các commit đã đẩy. `.gitattributes` đặt `anchors/** -text` để checkout không đổi byte.
