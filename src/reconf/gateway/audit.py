import hashlib, json, os

GENESIS = "0" * 64

def _hash_entry(prev_hash: str, payload: dict) -> str:
    raw = prev_hash + json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

class AuditLog:
    def __init__(self, path):
        self.path = path

    def _last_hash(self) -> str:
        last = GENESIS
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        last = json.loads(line)["entry_hash"]
        return last

    def append(self, payload: dict) -> dict:
        prev = self._last_hash()
        entry_hash = _hash_entry(prev, payload)
        record = {**payload, "prev_hash": prev, "entry_hash": entry_hash}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
        return record

    def verify(self)  -> bool:
        prev = GENESIS
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                r = json.loads(line)
                payload = {k: v for k, v in r.items() if k not in ("prev_hash","entry_hash")}
                if r["prev_hash"] != prev:
                    return False
                if r["entry_hash"] != _hash_entry(r["prev_hash"], payload):
                    return False
                prev = r["entry_hash"]
        return True