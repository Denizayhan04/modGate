"""Sandbox stage driver: verify -> SCANNING -> one gVisor run per file -> signals -> audit.

Contract with decide/ (see the modgate-stage skill): signals are recorded under stage "sandbox";
each inspected file gets ``INFO observed`` only when its run completed, and the stage ends with
``INFO stage_complete``. A file whose run could not be completed has ``ERROR sandbox_failed`` and
no ``observed``, so ``decide/`` can never read a missing run as a clean one.

Every run is also stored in the registry (``sandbox_runs``) with the runsc version it ran under.
"""
from __future__ import annotations

import shutil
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
from ..util import sha256_file
from . import rules, strace
from .base import DEFAULT_MEMORY_MB, MODES, Job, SandboxBackend, SandboxError

STAGE = "sandbox"            # signals of the convert run (decide's dynamic stage)
STAGES = {"convert": STAGE, "observe": "observe"}
SAFE_FORMATS = {Format.SAFETENSORS.value, Format.TEXT.value}
RUNNABLE_STATES = {Status.QUARANTINED.value, Status.SCANNING.value}


class SandboxStateError(Exception):
    """The intake is not in a state that allows the sandbox stage."""


@dataclass
class SandboxResult:
    intake_id: str
    verified: bool
    tampered: bool = False
    signals: list[Signal] = field(default_factory=list)
    duration_ms: int = 0

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for s in self.signals:
            out[s.severity.value] += 1
        return out


def run_dir(store: Store, intake_id: str, mode: str) -> Path:
    return store.root / "sandbox" / intake_id / mode


def converted_path(store: Store, intake_id: str, index: int) -> Path:
    return store.root / "converted" / intake_id / f"{index:03d}.safetensors"


def _fresh_private_dir(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(mode=0o700)
    return path


def run_stage(store: Store, registry: Registry, audit: AuditLog, intake_id: str, backend: SandboxBackend,
              mode: str = "convert", timeout_s: int = 300, actor: str = "modgate-sandbox",
              memory_mb: int = DEFAULT_MEMORY_MB,
              only_formats: frozenset[str] | set[str] | None = None) -> SandboxResult:
    if mode not in MODES:
        raise ValueError(f"unsupported sandbox mode {mode!r}; available: {', '.join(MODES)}")
    row = registry.get(intake_id)
    if row is None:
        raise IntakeError(f"unknown intake: {intake_id}")
    if row["status"] not in RUNNABLE_STATES:
        raise SandboxStateError(f"intake {intake_id} is {row['status']}; the sandbox runs on QUARANTINED or SCANNING")
    t0 = time.monotonic()
    stage = STAGES[mode]
    files = registry.files(intake_id)

    problems = verify(store, registry, intake_id)
    if problems:
        out = [Signal(rules.SOURCE, Severity.ERROR, "", "verify_failed", {"problem": p}) for p in problems]
        out = sigs.record(registry, intake_id, stage, out)
        audit.append("sandbox", {"id": intake_id, "ok": False, "mode": mode, "stopped": "verify_failed",
                                 "problems": problems})
        return SandboxResult(intake_id, False, False, out, int((time.monotonic() - t0) * 1000))

    if row["status"] == Status.QUARANTINED.value:
        registry.set_status(intake_id, Status.SCANNING, actor, "sandbox run started")
        audit.append("status", {"id": intake_id, "from": Status.QUARANTINED.value, "to": Status.SCANNING.value,
                                "actor": actor, "reason": "sandbox run started"})

    out: list[Signal] = []
    runsc_versions: set[str] = set()
    base = store.files_dir(intake_id)
    root = run_dir(store, intake_id, mode)
    if root.exists():
        shutil.rmtree(root)
    conv_dir = store.root / "converted" / intake_id
    if mode == "convert":
        if conv_dir.exists():
            for p in (conv_dir, *conv_dir.rglob("*")):
                if p.is_dir():
                    p.chmod(0o700)
            shutil.rmtree(conv_dir)
        registry.clear_conversions(intake_id)
    for i, f in enumerate(files):
        rel, fmt = f["path"], f["format"]
        if fmt in SAFE_FORMATS or (only_formats is not None and fmt not in only_formats):
            continue
        f0 = time.monotonic()
        job = Job(base / rel, f["sha256"], mode, timeout_s, memory_mb)
        try:
            res = backend.run(job, _fresh_private_dir(root / f"{i:03d}-{mode}"))
        except SandboxError as e:
            out.append(Signal(rules.SOURCE, Severity.ERROR, rel, "sandbox_failed", {"reason": str(e)[:600]}))
            continue
        except Exception as e:  # a backend must not raise anything else; if it does, fail closed
            out.append(Signal(rules.SOURCE, Severity.ERROR, rel, "sandbox_failed",
                              {"reason": f"backend_raised {type(e).__name__}: {e}"[:600]}))
            continue
        trace = strace.parse(res.strace)
        limit = rules.trace_limit_signal(res.wrapper, rel)
        found = (([limit] if limit else []) + rules.behaviour_signals(trace, rel, mode)
                 + rules.report_signals(res.wrapper, res.report, rel, mode))
        status = (res.report or {}).get("status")
        if status == "converted" and res.converted is not None:
            target = converted_path(store, intake_id, i)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(res.converted), target)
            target.chmod(0o444)
            registry.record_conversion(
                intake_id, rel, f["sha256"], target.relative_to(store.root).as_posix(), sha256_file(target),
                target.stat().st_size, (res.report or {}).get("equivalent") is True,
                (res.report or {}).get("tensor_count"), ((res.runsc.get("version") or "").splitlines() or [None])[0])
            found.append(Signal(rules.SOURCE, Severity.INFO, rel, "conversion_stored",
                                {"path": target.relative_to(store.root).as_posix()}))
        runsc = res.runsc
        runsc_versions.add((runsc.get("version") or "unknown").splitlines()[0])
        timed_out = bool(res.wrapper.get("timed_out"))
        if not timed_out and res.report is not None:
            found.append(Signal(rules.SOURCE, Severity.INFO, rel, "observed", {
                "mode": mode, "status": status, "syscalls": len(trace.calls),
                "unparsed_lines": len(trace.unparsed), "unknown_results": trace.result_unknown,
                "duration_ms": int((time.monotonic() - f0) * 1000), "guest_ms": (res.report or {}).get("duration_ms"),
                "exit_code": res.wrapper.get("exit_code")}))
        registry.record_sandbox_run(intake_id, rel, mode, status or "no_report", res.wrapper.get("exit_code"),
                                    timed_out, int((time.monotonic() - f0) * 1000), runsc.get("version"),
                                    runsc.get("dpkg"), res.report, len(trace.calls),
                                    res.out_dir.relative_to(store.root).as_posix())
        out.extend(found)

    try:
        after = verify(store, registry, intake_id)
    except Exception as e:  # an unverifiable quarantine counts as tampered
        after = [f"verification failed: {type(e).__name__}: {e}"]
    known = {f["path"] for f in files}
    out.extend(Signal("modgate.intake@1", Severity.ERROR, p.partition(": ")[0] if p.partition(": ")[0] in known
                      else "", "post_scan_tamper", {"problem": p}) for p in after)
    ms = int((time.monotonic() - t0) * 1000)
    out.append(Signal(rules.SOURCE, Severity.INFO, "", "stage_complete", {
        "duration_ms": ms, "files": len(files), "mode": mode, "backend": backend.describe(),
        "runsc": sorted(runsc_versions)}))
    out = sigs.record(registry, intake_id, stage, out)
    result = SandboxResult(intake_id, True, bool(after), out, ms)
    audit.append("sandbox", {"id": intake_id, "ok": not after, "mode": mode, "counts": result.counts(),
                             "runsc": sorted(runsc_versions), "duration_ms": ms})
    return result
