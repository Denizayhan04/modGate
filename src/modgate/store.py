"""On-disk layout of a ModGate store.

<root>/
  registry.db              SQLite registry (intakes, files, status history)
  audit.log                hash-chained JSONL audit log
  raw/<intake_id>/<stage>.jsonl   signals before deduplication
  quarantine/<intake_id>/
      manifest.json        read-only
      files/...            read-only copy of the submitted model
  .staging/<intake_id>/    temporary, only while an intake is in progress
"""
from __future__ import annotations

from pathlib import Path


class Store:
    def __init__(self, root: Path | str):
        self.root = Path(root).resolve()
        self.db = self.root / "registry.db"
        self.audit = self.root / "audit.log"
        self.quarantine = self.root / "quarantine"
        self.staging = self.root / ".staging"

    def ensure(self) -> "Store":
        for d in (self.root, self.quarantine, self.staging):
            d.mkdir(parents=True, exist_ok=True)
        return self

    def intake_dir(self, intake_id: str) -> Path:
        return self.quarantine / intake_id

    def files_dir(self, intake_id: str) -> Path:
        return self.intake_dir(intake_id) / "files"
