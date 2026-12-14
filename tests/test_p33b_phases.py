"""33b (iii-b), sửa đổi 14/12 21:05: mốc giai đoạn Auto-Recon từ `docker logs -t` + chi phí cổng tại mốc (nhãn: đã xem dữ
liệu lần thử 2). Không sửa công cụ: chỉ đọc dòng '[*] <giai đoạn> : Start...' / ': Finished ...' của chính nó."""
import datetime as dt
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

import p33b_run as R  # noqa: E402


def test_phases_spent_at_marks():
    t0 = dt.datetime(2026, 12, 14, 12, 46, 0, tzinfo=dt.timezone.utc).timestamp()
    lines = ["2026-12-14T12:46:00.500000000Z [*] Domain OSINT Subfinder         : Start...",
             "2026-12-14T12:46:13.000Z [*] Domain OSINT Subfinder         : Finished successfully in 13.0s",
             "2026-12-14T12:50:20Z \x1b[F[*] Collect all domain information : Start...",
             "2026-12-14T12:50:21Z | 1    | store.example.lab |", "không có mốc"]
    rows = [{"t": t0 + 0.2, "spent": 3}, {"t": t0 + 12.9, "spent": 400}, {"t": t0 + 250, "spent": 10000},
            {"t": t0 + 260, "decision": "deny", "spent": 10000}, {"t": None}]
    ph = R.phases(lines, rows)
    assert [(p["phase"], p["event"], p["spent_at"]) for p in ph] == [
        ("Domain OSINT Subfinder", "start", 3), ("Domain OSINT Subfinder", "finished", 400),
        ("Collect all domain information", "start", 10000)]
    assert ph[0]["t"] == round(t0 + 0.5, 3)


def test_cc_missing_is_not_ok(tmp_path):
    r = R._cc(str(tmp_path / "none.json"))
    assert r["ok"] is False
