import hashlib, json, os
from datetime import datetime, timezone

GENESIS = "0" * 64

def _hash_entry(prev_hash: str, payload: dict) -> str:
    raw = prev_hash + json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

class AuditLog:
    """Audit log chuoi bam (moi dong mang prev_hash + entry_hash).

    Mo hinh de doa:
    - verify(): phat hien sua/xoa/chen MOT PHAN chuoi. Khong phat hien ke ghi de CA chuoi (tinh lai moi hash).
    - Neo (anchor): sau moi run, entry_hash cuoi duoc ghi them vao file neo append-only (anchors/audit_anchors.jsonl).
      verify_with_anchor() doi chieu dau chuoi voi neo MOI NHAT cua audit do -> phat hien sua/xoa/ghi de ca chuoi
      boi tien trinh KHONG ghi duoc vao file neo.
    - KHONG chong ke co toan quyen may (sua duoc ca audit lan file neo); muon vay can neo ra ngoai may
      (vd commit git da push, dich vu timestamp)."""

    def __init__(self, path, anchor_path=None, read_anchor_paths=()):
        """anchor_path: file neo GHI (append-only; vd anchors/<machine_id>.jsonl). read_anchor_paths: file neo CHI DOC
        them (vd anchors/audit_anchors.jsonl cu, duoc git theo doi) - neo moi nhat tim o moi noi (cu truoc, moi sau)."""
        self.path = path
        self.anchor_path = anchor_path
        self.read_anchor_paths = [p for p in read_anchor_paths if p and p != anchor_path]

    def _records(self):
        if not os.path.exists(self.path):
            return
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    yield json.loads(line)

    def _last_hash(self) -> str:
        last = GENESIS
        for r in self._records():
            last = r["entry_hash"]
        return last

    def head(self) -> str:
        return self._last_hash()

    def append(self, payload: dict) -> dict:
        prev = self._last_hash()
        entry_hash = _hash_entry(prev, payload)
        record = {**payload, "prev_hash": prev, "entry_hash": entry_hash}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
        return record

    def verify(self) -> bool:
        prev = GENESIS
        for r in self._records():
            payload = {k: v for k, v in r.items() if k not in ("prev_hash", "entry_hash")}
            if r["prev_hash"] != prev:
                return False
            if r["entry_hash"] != _hash_entry(r["prev_hash"], payload):
                return False
            prev = r["entry_hash"]
        return True

    def anchor(self, run_id: str) -> dict:
        """Ghi them (append-only) dau chuoi hien tai vao file neo."""
        if not self.anchor_path:
            raise ValueError("chua cau hinh anchor_path")
        os.makedirs(os.path.dirname(os.path.abspath(self.anchor_path)), exist_ok=True)
        rec = {"run_id": run_id, "audit": os.path.basename(self.path), "head": self.head(),
               "n_entries": sum(1 for _ in self._records()),
               "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}
        with open(self.anchor_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
        return rec

    def latest_anchor(self):
        name, last = os.path.basename(self.path), None
        for p in [*self.read_anchor_paths, self.anchor_path]:
            if not p or not os.path.exists(p):
                continue
            with open(p, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        r = json.loads(line)
                        if r.get("audit") == name:
                            last = r
        return last

    def verify_with_anchor(self) -> bool:
        """Chuoi hop le VA dau chuoi + so dong khop neo moi nhat cua audit nay (khong co neo -> False)."""
        a = self.latest_anchor()
        if a is None or not self.verify():
            return False
        return a["head"] == self.head() and a["n_entries"] == sum(1 for _ in self._records())
