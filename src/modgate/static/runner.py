"""Static stage driver: verify -> SCANNING -> analyzers per file -> verify -> signals -> audit.

The stage emits signals only; the intake stays in SCANNING because the verdict is
produced later by ``decide/`` (project rule 4). Analyzer choice depends on the
content-detected format recorded at intake:

* ``safetensors`` / ``text``: data-only, only ``INFO skipped_safe_format``.
Unless ``normalize=False``, each analyzer sees the file under the canonical extension
of its detected format (``normalize.py``). Every analyzer signal carries
``original_path``, ``scanned_path`` and ``normalized`` in its evidence.

* everything else (pickle, pytorch_zip, numpy, unknown, and also formats such as
  hdf5/gguf/onnx/zip that no wrapper fully covers): every analyzer runs. A tool that
  cannot handle a file reports ``ERROR`` (fail-closed) instead of staying silent.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from .. import signals as sigs
from ..audit import AuditLog
from ..formats import Format
from ..intake import IntakeError, verify
from ..registry import Registry, Status
from ..signals import Severity, Signal
from ..store import Store
from .base import StaticAnalyzer
from .normalize import normalized

STAGE = "static"
SOURCE = "modgate.static@1"
SAFE_FORMATS = {Format.SAFETENSORS.value, Format.TEXT.value}
SCANNABLE_STATES = {Status.QUARANTINED.value, Status.SCANNING.value}


class ScanStateError(Exception):
    """The intake is not in a state that allows scanning."""


@dataclass
class ScanResult:
    intake_id: str
    verified: bool                  # False: pre-scan verify failed, nothing was analysed
    tampered: bool = False          # True: quarantined copy changed during the scan
    signals: list[Signal] = field(default_factory=list)
    duration_ms: int = 0

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for s in self.signals:
            out[s.severity.value] += 1
        return out


def default_analyzers() -> list[StaticAnalyzer]:
    from .fickling import FicklingScanner
    from .modelaudit import ModelAuditScanner
    from .modelscan import ModelScanScanner
    from .picklescan import PickleScanScanner
    return [PickleScanScanner(), ModelScanScanner(), FicklingScanner(), ModelAuditScanner()]


def _problem_file(problem: str, known: set[str]) -> str:
    head, sep, _ = problem.partition(": ")
    return head if sep and head in known else ""


def scan(store: Store, registry: Registry, audit: AuditLog, intake_id: str,
         analyzers: list[StaticAnalyzer] | None = None, actor: str = "modgate-static",
         normalize: bool = True) -> ScanResult:
    row = registry.get(intake_id)
    if row is None:
        raise IntakeError(f"unknown intake: {intake_id}")
    if row["status"] not in SCANNABLE_STATES:
        raise ScanStateError(
            f"intake {intake_id} is {row['status']}; scan only runs on QUARANTINED or SCANNING")
    analyzers = default_analyzers() if analyzers is None else analyzers
    t0 = time.monotonic()
    files = registry.files(intake_id)
    known = {f["path"] for f in files}

    problems = verify(store, registry, intake_id)
    if problems:
        # Quarantined copy no longer matches the registry: no analyzer may see it.
        out = [Signal("modgate.intake@1", Severity.ERROR, _problem_file(p, known), "verify_failed",
                      {"problem": p}) for p in problems]
        sigs.record(registry, intake_id, STAGE, out)
        audit.append("scan", {"id": intake_id, "ok": False, "stopped": "verify_failed",
                              "problems": problems})
        return ScanResult(intake_id, False, False, out, int((time.monotonic() - t0) * 1000))

    if row["status"] == Status.QUARANTINED.value:
        registry.set_status(intake_id, Status.SCANNING, actor, "static scan started")
        audit.append("status", {"id": intake_id, "from": Status.QUARANTINED.value,
                                "to": Status.SCANNING.value, "actor": actor,
                                "reason": "static scan started"})

    out: list[Signal] = []
    base = store.files_dir(intake_id)
    for f in files:
        rel, fmt = f["path"], f["format"]
        if fmt in SAFE_FORMATS:
            out.append(Signal(SOURCE, Severity.INFO, rel, "skipped_safe_format", {"format": fmt}))
            continue
        for a in analyzers:
            scanned_path = rel
            try:
                with normalized(base / rel, fmt, enabled=normalize) as target:
                    changed = target.name != Path(rel).name
                    if changed:
                        scanned_path = (Path(rel).parent / target.name).as_posix()
                    found = a.analyze(target, rel=rel, fmt=fmt)
            except Exception as e:  # analyzers should not raise; if one does, fail closed
                found = [Signal(f"{a.name}@unknown", Severity.ERROR, rel, "scan_error",
                                {"reason": "analyzer_raised", "exception": f"{type(e).__name__}: {e}"})]
            for s in found:
                s.evidence.update(original_path=rel, scanned_path=scanned_path,
                                  normalized=scanned_path != rel)
            out.extend(found)
    # Analyzers process hostile input as our user: make sure none of them (or anything
    # else) altered the quarantine while the scan ran.
    try:
        after = verify(store, registry, intake_id)
    except Exception as e:  # fail closed: an unverifiable quarantine counts as tampered
        after = [f"verification failed: {type(e).__name__}: {e}"]
    out.extend(Signal("modgate.intake@1", Severity.ERROR, _problem_file(p, known), "post_scan_tamper",
                      {"problem": p}) for p in after)

    ms = int((time.monotonic() - t0) * 1000)
    out.append(Signal(SOURCE, Severity.INFO, "", "stage_complete", {
        "duration_ms": ms, "files": len(files), "normalize": normalize,
        "analyzers": {a.name: a.version() for a in analyzers},
    }))
    sigs.record(registry, intake_id, STAGE, out)
    result = ScanResult(intake_id, True, bool(after), out, ms)
    audit.append("scan", {"id": intake_id, "ok": not after, "post_scan_problems": after,
                          "counts": result.counts(), "normalize": normalize,
                          "analyzers": {a.name: a.version() for a in analyzers}, "duration_ms": ms})
    return result
