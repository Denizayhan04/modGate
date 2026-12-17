"""Append-only, hash-chained audit log (JSON Lines).

Every entry stores the hash of the previous entry, so editing or deleting a
line in the middle breaks the chain and `verify()` reports it. This makes the
log tamper-*evident*; to make it tamper-resistant, periodically anchor the
latest hash somewhere the attacker cannot rewrite (e.g. in a signed
attestation in the signing stage).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from .util import utcnow_iso

try:  # POSIX
    import fcntl

    def _lock(f):
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)

    def _unlock(f):
        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
except ImportError:  # pragma: no cover - Windows: single-writer assumption
    def _lock(f):
        pass

    def _unlock(f):
        pass


GENESIS = "0" * 64


def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)

    def append(self, event: str, data: dict) -> dict:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a+b") as f:
            _lock(f)
            try:
                last = self._last_entry(f)
                entry = {
                    "seq": last["seq"] + 1 if last else 1,
                    "at": utcnow_iso(),
                    "event": event,
                    "data": data,
                    "prev": last["hash"] if last else GENESIS,
                }
                entry["hash"] = _entry_hash(entry)
                line = json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n"
                f.seek(0, os.SEEK_END)
                f.write(line.encode("utf-8"))
                f.flush()
                os.fsync(f.fileno())
            finally:
                _unlock(f)
        return entry

    def last(self) -> dict | None:
        """The newest entry (``seq``, ``hash``, ...), or None for an empty log."""
        if not self.path.exists():
            return None
        with open(self.path, "rb") as f:
            return self._last_entry(f)

    @staticmethod
    def _last_entry(f) -> dict | None:
        size = f.seek(0, os.SEEK_END)
        if size == 0:
            return None
        block = 64 * 1024
        while True:
            start = max(0, size - block)
            f.seek(start)
            lines = [ln for ln in f.read(size - start).split(b"\n") if ln.strip()]
            if lines and (start == 0 or len(lines) > 1):
                return json.loads(lines[-1])
            block *= 2

    def entries(self):
        if not self.path.exists():
            return
        with open(self.path, "rb") as f:
            for lineno, raw in enumerate(f, 1):
                if raw.strip():
                    yield lineno, raw

    def verify(self) -> list[str]:
        problems: list[str] = []
        prev, expected_seq = GENESIS, 1
        for lineno, raw in self.entries():
            try:
                entry = json.loads(raw)
            except json.JSONDecodeError:
                problems.append(f"line {lineno}: not valid JSON")
                return problems
            if entry.get("seq") != expected_seq:
                problems.append(f"line {lineno}: seq {entry.get('seq')} (expected {expected_seq})")
            if entry.get("prev") != prev:
                problems.append(f"line {lineno}: chain broken (prev hash mismatch)")
            if _entry_hash(entry) != entry.get("hash"):
                problems.append(f"line {lineno}: entry hash mismatch (modified)")
            prev = entry.get("hash")
            expected_seq = (entry.get("seq") or expected_seq) + 1
        return problems
