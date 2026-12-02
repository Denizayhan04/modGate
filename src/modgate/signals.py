"""Signal data model shared by all pipeline stages (stdlib-only).

Stages emit signals; they never decide. Only ``decide/`` turns signals into a verdict.
Signals are persisted per (intake, stage). Recording a stage again replaces that
stage's previous signals, so re-running a stage is idempotent.

Repeated findings are collapsed to one row per (source, severity, kind, file, callable);
findings that name no callable are only merged when their description is identical. A
merged row keeps the first occurrence's evidence plus ``count`` and up to
``MAX_LOCATIONS`` ``locations``. Severity is part of the key so a merge never downgrades.
The unmerged signals are written to ``<store>/raw/<intake_id>/<stage>.jsonl``.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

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


MAX_LOCATIONS = 5
# Evidence fields that describe a finding which names no callable.
_DESCRIPTORS = ("rule_code", "message", "reason", "problem", "problems", "category", "description",
                "analysis", "format")


def _callable_of(evidence: dict) -> str | None:
    for src in (evidence, evidence.get("details")):
        if not isinstance(src, dict):
            continue
        module, name = src.get("module"), src.get("name") or src.get("operator")
        if module and name:
            return f"{module}.{name}"
        for key in ("import_reference", "associated_global"):
            if src.get(key):
                return str(src[key])
    return None


def _key(s: Signal) -> tuple:
    what = _callable_of(s.evidence)
    if what is None:
        what = json.dumps({k: s.evidence.get(k) for k in _DESCRIPTORS}, sort_keys=True, ensure_ascii=False)
    return (s.source, s.severity, s.kind, s.file, what)


def _location_of(evidence: dict) -> str | None:
    parts = []
    if evidence.get("member"):
        parts.append(str(evidence["member"]))
    details = evidence.get("details") if isinstance(evidence.get("details"), dict) else {}
    pos = next((details[k] for k in ("opcode_position", "position", "global_position")
                if details.get(k) is not None), None)
    if pos is not None:
        parts.append(f"pos {pos}")
    elif evidence.get("location"):
        parts.append(str(evidence["location"]))
    return " @ ".join(parts) or None


def deduplicate(signals: list[Signal]) -> list[Signal]:
    """Collapse repeats, keeping first-occurrence order."""
    groups: dict[tuple, list[Signal]] = {}
    for s in signals:
        groups.setdefault(_key(s), []).append(s)
    out = []
    for group in groups.values():
        first = group[0]
        if len(group) == 1:
            out.append(first)
            continue
        locations = list(dict.fromkeys(loc for s in group if (loc := _location_of(s.evidence))))
        evidence = {**first.evidence, "count": len(group), "locations": locations[:MAX_LOCATIONS]}
        out.append(Signal(first.source, first.severity, first.file, first.kind, evidence, first.at))
    return out


def raw_path(registry: Registry, intake_id: str, stage: str) -> Path:
    return registry.db_path.parent / "raw" / intake_id / f"{stage}.jsonl"


def _write_raw(path: Path, signals: list[Signal]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8", errors="backslashreplace") as f:
        for s in signals:
            f.write(json.dumps(s.to_dict(), sort_keys=True, ensure_ascii=False) + "\n")
    os.replace(tmp, path)


def record(registry: Registry, intake_id: str, stage: str, signals: list[Signal]) -> list[Signal]:
    """Replace ``stage``'s signals for ``intake_id``; returns the rows actually stored."""
    _write_raw(raw_path(registry, intake_id, stage), signals)
    signals = deduplicate(signals)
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
    return signals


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
