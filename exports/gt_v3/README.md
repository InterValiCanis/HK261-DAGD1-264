# GT v3 của 8 biến thể dev

`may-nha/<biến thể>/run1` và `run2` là hai lần dựng độc lập; `gt_v3_final.json` của hai lần trùng nhau ở cả 8 biến thể. Bộ chấm đọc `run1/gt_v3_final.json` và `run1/audit.jsonl`.

- Đặc tả: `notes/gt_v3_spec.md`. Commit bộ dựng: `7469006` (dựng trên lab), `fd98938` (bước hoàn thiện A–E).
- sha256 từng tệp: `MANIFEST_dev.json`. Kiểm: `python scripts/gt_dev_manifest.py`.
- GT held-out (t05, t06, n01) không có ở đây và không được đưa vào repo: `.gitignore` và `tests/test_gt_handover.py` chặn.

Chấm lại một run dev:

    PYTHONPATH=src python -m reconf score --run-dir docs/demo/runs/greedy_static_B1000

Báo cáo vòng 2 (khoảng 10 phút):

    git fetch origin "+refs/heads/results/*:refs/remotes/origin/results/*"
    python scripts/gather_round2.py --out round2_src
    PYTHONPATH=src python -m reconf report round2 -- --src round2_src
