"""Signal data model shared by all pipeline stages (stdlib-only).

Stages emit signals; they never decide. Only ``decide/`` turns signals into a verdict.
Signals are persisted per (intake, stage). Recording a stage again replaces that
stage's previous signals, so re-running a stage is idempotent.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum

from .registry import Registry
from .util import utcnow_iso


class Severity(str, Enum):
    CRITICAL = "CRITICAL"      # tool says dangerous / malicious
    SUSPICIOUS = "SUSPICIOUS"  # tool says suspicious / unknown / warning
    INFO = "INFO"              # informational (coverage bookkeeping etc.)
    ERROR = "ERROR"            # analysis failed; fail-closed, never "clean"


@dataclass(frozen=True)
class Signal:
    source: str                # tool name + pinned version, e.g. "picklescan@1.0.5"
    severity: Severity
    file: str                  # intake-relative POSIX path
    kind: str                  # short snake_case category
    evidence: dict = field(default_factory=dict)  # JSON-serialisable
    at: str = field(default_factory=utcnow_iso)

    def to_dict(self) -> dict:
        return {"source": self.source, "severity": self.severity.value, "file": self.file,
                "kind": self.kind, "evidence": self.evidence, "at": self.at}


def record(registry: Registry, intake_id: str, stage: str, signals: list[Signal]) -> None:
    """Replace ``stage``'s signals for ``intake_id`` in one transaction."""
    rows = [
        (intake_id, stage, s.source, s.severity.value, s.file, s.kind,
         json.dumps(s.evidence, sort_keys=True, ensure_ascii=False), s.at)
        for s in signals
    ]
    with registry.transaction() as c:
        c.execute("DELETE FROM signals WHERE intake_id = ? AND stage = ?", (intake_id, stage))
        c.executemany(
            "INSERT INTO signals (intake_id, stage, source, severity, file, kind, evidence, at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )


def load(registry: Registry, intake_id: str, stage: str | None = None) -> list[Signal]:
    sql = "SELECT * FROM signals WHERE intake_id = ?"
    params: tuple = (intake_id,)
    if stage is not None:
        sql += " AND stage = ?"
        params += (stage,)
    rows = registry.query(sql + " ORDER BY id", params)
    return [
        Signal(source=r["source"], severity=Severity(r["severity"]), file=r["file"],
               kind=r["kind"], evidence=json.loads(r["evidence"]), at=r["at"])
        for r in rows
    ]


def load_with_stage(registry: Registry, intake_id: str) -> list[tuple[str, Signal]]:
    rows = registry.query("SELECT * FROM signals WHERE intake_id = ? ORDER BY id", (intake_id,))
    return [
        (r["stage"], Signal(source=r["source"], severity=Severity(r["severity"]), file=r["file"],
                            kind=r["kind"], evidence=json.loads(r["evidence"]), at=r["at"]))
        for r in rows
    ]
