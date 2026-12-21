"""Static stage driver: verify -> SCANNING -> analyzers per file -> verify -> signals -> audit.

The stage emits signals only; the intake stays in SCANNING because the verdict is
produced later by ``decide/`` (project rule 4). Analyzer choice depends on the
content-detected format recorded at intake:

* ``safetensors`` / ``text``: data-only, only ``INFO skipped_safe_format``.
Unless ``normalize=False``, each analyzer sees the file under the canonical extension
of its detected format (``normalize.py``). Every analyzer signal carries
``original_path``, ``scanned_path`` and ``normalized`` in its evidence.

* other known formats: only analyzers listed for the format in ``applicability.json``
  run; the others get ``INFO not_applicable``. Their failures are ``ERROR``.
* ``unknown``: every analyzer runs. A tool that explicitly says it does not support
  the file gets ``INFO unsupported``; crashes, timeouts, unparsable output stay ``ERROR``.
* gguf / onnx / hdf5 / keras_v3 / tf_savedmodel are outside v1 scope:
  ``ERROR out_of_scope_format``.
* Coverage rule: every file that is not safetensors/text needs at least one analyzer
  that completed successfully, else ``ERROR no_coverage``.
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
from .applicability import load_table, supported_formats
from .base import StaticAnalyzer
from .normalize import normalized

STAGE = "static"
SOURCE = "modgate.static@1"
SAFE_FORMATS = {Format.SAFETENSORS.value, Format.TEXT.value}
SCANNABLE_STATES = {Status.QUARANTINED.value, Status.SCANNING.value}
OUT_OF_SCOPE_FORMATS = {Format.GGUF.value, Format.ONNX.value, Format.HDF5.value,
                        Format.KERAS_V3.value, Format.TF_SAVEDMODEL.value}
OUT_OF_SCOPE_REASON = "v1 yalnızca pickle tabanlı PyTorch ve safetensors destekler"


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
    from .opcode import OpcodeAnalyzer
    from .picklescan import PickleScanScanner
    return [PickleScanScanner(), ModelScanScanner(), FicklingScanner(), ModelAuditScanner(), OpcodeAnalyzer()]


def _problem_file(problem: str, known: set[str]) -> str:
    head, sep, _ = problem.partition(": ")
    return head if sep and head in known else ""


def _downgrade_unsupported(found: list[Signal]) -> list[Signal]:
    """Unknown format only: an explicit "I don't support this" is not a failure.

    Applies only if that is the tool's sole kind of ERROR; any crash, timeout or parse
    error keeps everything as it is.
    """
    errors = [s for s in found if s.severity is Severity.ERROR]
    if not errors or any(s.kind != "unsupported_format" for s in errors):
        return found
    return [Signal(s.source, Severity.INFO, s.file, "unsupported", s.evidence, s.at)
            if s.kind == "unsupported_format" else s for s in found]


def _completed(found: list[Signal]) -> bool:
    return (any(s.kind == "scanned" for s in found)
            and not any(s.severity is Severity.ERROR or s.kind == "incomplete_coverage" for s in found))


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
    table = load_table()
    applicable = [(a, supported_formats(a, table)) for a in analyzers]  # fails before any change
    t0 = time.monotonic()
    files = registry.files(intake_id)
    known = {f["path"] for f in files}

    problems = verify(store, registry, intake_id)
    if problems:
        # Quarantined copy no longer matches the registry: no analyzer may see it.
        out = [Signal("modgate.intake@1", Severity.ERROR, _problem_file(p, known), "verify_failed",
                      {"problem": p}) for p in problems]
        out = sigs.record(registry, intake_id, STAGE, out)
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
        if fmt in OUT_OF_SCOPE_FORMATS:
            out.append(Signal(SOURCE, Severity.ERROR, rel, "out_of_scope_format",
                              {"format": fmt, "reason": OUT_OF_SCOPE_REASON}))
        covered = False
        for a, formats in applicable:
            if fmt != Format.UNKNOWN.value and fmt not in formats:
                out.append(Signal(f"{a.name}@{a.version()}", Severity.INFO, rel, "not_applicable",
                                  {"format": fmt}))
                continue
            scanned_path = rel
            try:
                with normalized(base / rel, fmt, enabled=normalize, workdir=store.staging) as target:
                    changed = target.name != Path(rel).name
                    if changed:
                        scanned_path = (Path(rel).parent / target.name).as_posix()
                    found = a.analyze(target, rel=rel, fmt=fmt)
            except Exception as e:  # analyzers should not raise; if one does, fail closed
                found = [Signal(f"{a.name}@unknown", Severity.ERROR, rel, "scan_error",
                                {"reason": "analyzer_raised", "exception": f"{type(e).__name__}: {e}"})]
            if fmt == Format.UNKNOWN.value:
                found = _downgrade_unsupported(found)
            for s in found:
                s.evidence.update(original_path=rel, scanned_path=scanned_path,
                                  normalized=scanned_path != rel)
            out.extend(found)
            covered = covered or _completed(found)
        if not covered:
            out.append(Signal(SOURCE, Severity.ERROR, rel, "no_coverage",
                              {"format": fmt, "reason": "no analyzer completed successfully"}))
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
    out = sigs.record(registry, intake_id, STAGE, out)
    result = ScanResult(intake_id, True, bool(after), out, ms)
    audit.append("scan", {"id": intake_id, "ok": not after, "post_scan_problems": after,
                          "counts": result.counts(), "normalize": normalize,
                          "analyzers": {a.name: a.version() for a in analyzers}, "duration_ms": ms})
    return result
