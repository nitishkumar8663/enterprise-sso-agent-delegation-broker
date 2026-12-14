"""Append-only audit log with a hash chain.

Every entry records its sequence number, time, event, actor, and
detail, plus the SHA-256 of the previous entry hash and its own
payload. Verifying the chain recomputes every link: changing one
recorded entry, or dropping one, breaks verification.
"""

import hashlib
import json
import time


class AuditLog:
    def __init__(self, path=None):
        self.path = path
        self.entries = []
        self._last_hash = "0" * 64
        if path:
            self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if line:
                        entry = json.loads(line)
                        self.entries.append(entry)
                        self._last_hash = entry["hash"]
        except FileNotFoundError:
            pass

    def record(self, event, actor, detail=None, now=None):
        entry = {
            "seq": len(self.entries) + 1,
            "ts": int(now if now is not None else time.time()),
            "event": event,
            "actor": actor,
            "detail": detail or {},
            "prev": self._last_hash,
        }
        payload = json.dumps(entry, sort_keys=True).encode("utf-8")
        entry["hash"] = hashlib.sha256(payload).hexdigest()
        self._last_hash = entry["hash"]
        self.entries.append(entry)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify(self):
        """Return (True, None) when the chain is intact, else
        (False, sequence number of the first broken entry)."""
        prev = "0" * 64
        for entry in self.entries:
            if entry.get("prev") != prev:
                return False, entry.get("seq")
            check = dict(entry)
            claimed = check.pop("hash", None)
            payload = json.dumps(check, sort_keys=True).encode("utf-8")
            if hashlib.sha256(payload).hexdigest() != claimed:
                return False, entry.get("seq")
            prev = claimed
        return True, None
