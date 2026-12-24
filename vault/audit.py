"""Trilha de auditoria à prova de adulteração (hash encadeado).

Cada linha guarda o SHA-256 da linha anterior. Apagar, editar ou reordenar
qualquer evento quebra a cadeia, e `verify()` aponta onde.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(entry: dict) -> str:
    body = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def record(self, event: str, **details) -> dict:
        with self._lock:
            entry = {"ts": round(time.time(), 3), "event": event, "details": details, "prev": self._last_hash()}
            entry["hash"] = _digest({k: v for k, v in entry.items() if k != "hash"})
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            return entry

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open(encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def verify(self) -> dict:
        prev = GENESIS
        for i, entry in enumerate(self.entries()):
            expected = _digest({k: v for k, v in entry.items() if k != "hash"})
            if entry.get("prev") != prev or entry.get("hash") != expected:
                return {"ok": False, "broken_at": i, "event": entry.get("event")}
            prev = entry["hash"]
        return {"ok": True, "entries": len(self.entries())}
