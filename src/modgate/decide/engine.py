"""Turns the signals of an intake into a verdict.

``evaluate`` is pure (no I/O), so benchmarks can apply several policies to the same scan.
``decide`` evaluates an intake in SCANNING, records the decision and moves the intake.

Per file, first match wins; the intake gets the most severe file verdict:

1. any ERROR (any source)                                     -> REJECT
2. CRITICAL from a source with reject authority               -> REJECT, hash is blocked
3. CRITICAL from a source the policy does not know            -> REJECT
4. required coverage missing                                  -> REJECT
5. safetensors/text: ACCEPT unless the content is anomalous (REJECT) or something is SUSPICIOUS (see 6)
6. anything else needs dynamic analysis: none yet -> NEEDS_DYNAMIC; clean -> CONVERT_ONLY;
   incomplete -> REJECT; SUSPICIOUS -> ``dynamic_suspicious``

CRITICAL from a source without reject authority counts as SUSPICIOUS; the stored signal is unchanged.
In ``static_only`` mode dynamic signals are ignored and NEEDS_DYNAMIC becomes ``static_only_needs_dynamic``.
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from enum import Enum

from ..audit import AuditLog
from ..intake import verify
from ..registry import Registry, Status
from ..signals import Severity, Signal, load_with_stage
from ..static.runner import SAFE_FORMATS
from ..static.runner import STAGE as STATIC_STAGE
from ..store import Store
from .policy import Policy, load_policy


class Verdict(str, Enum):
    ACCEPT = "ACCEPT"
    CONVERT_ONLY = "CONVERT_ONLY"
    NEEDS_DYNAMIC = "NEEDS_DYNAMIC"
    REJECT = "REJECT"


_ORDER = [Verdict.ACCEPT, Verdict.CONVERT_ONLY, Verdict.NEEDS_DYNAMIC, Verdict.REJECT]
_NEXT_STATUS = {Verdict.REJECT: Status.REJECTED, Verdict.CONVERT_ONLY: Status.CONVERTING,
                Verdict.ACCEPT: Status.SIGNING}


class DecisionStateError(Exception):
    """The intake is unknown or not in a state that can be decided."""


@dataclass
class FileVerdict:
    path: str
    verdict: Verdict
    reasons: list[str] = field(default_factory=list)
    block_hash: bool = False


@dataclass
class Decision:
    verdict: Verdict
    files: list[FileVerdict]
    reasons: list[str]              # intake-level problems
    mode: str
    policy_version: str
    policy_sha256: str

    def to_dict(self) -> dict:
        return asdict(self)         # Verdict is a str enum, so this is JSON-serialisable


def _name(signal: Signal) -> str:
    return signal.source.partition("@")[0]


def _why(label: str, signals: list[Signal]) -> list[str]:
    return sorted({f"{label}: {s.source} {s.kind}" for s in signals})


def evaluate(files: list[dict], staged: list[tuple[str, Signal]], problems: list[str], policy: Policy) -> Decision:
    """``files`` are registry file rows; ``staged`` is ``signals.load_with_stage`` output."""
    if policy.mode == "static_only":
        staged = [(st, s) for st, s in staged if st != policy.dynamic_stage]
    known = {f["path"] for f in files}
    reasons = [f"verify failed: {p}" for p in problems]

    done = [s for st, s in staged if st == STATIC_STAGE and s.kind == "stage_complete"]
    if not done:
        reasons.append("static stage did not complete")
    else:
        missing = set(policy.required_analyzers) - set(done[-1].evidence.get("analyzers", {}))
        if missing:
            reasons.append(f"analyzers did not run: {', '.join(sorted(missing))}")
    if not files:
        reasons.append("intake has no files")
    for st, s in staged:            # findings that belong to no registered file
        if s.file not in known and s.severity is not Severity.INFO:
            reasons.append(f"{st}: {s.source} {s.kind} ({s.file or 'whole intake'})")

    dynamic = [s for st, s in staged if st == policy.dynamic_stage]
    dynamic_done = any(s.kind == "stage_complete" for s in dynamic)
    verdicts = [_file_verdict(f, staged, bool(dynamic), dynamic_done, policy) for f in files]
    if problems:                    # the quarantine cannot be trusted, so neither can a hash match
        for v in verdicts:
            v.block_hash = False
    worst = max((v.verdict for v in verdicts), key=_ORDER.index, default=Verdict.REJECT)
    if reasons:
        worst = Verdict.REJECT
    return Decision(worst, verdicts, reasons, policy.mode, policy.version, policy.sha256)


def _file_verdict(f: dict, staged, has_dynamic: bool, dynamic_done: bool, policy: Policy) -> FileVerdict:
    path = f["path"]
    mine = [(st, s) for st, s in staged if s.file == path]
    errors = [s for _, s in mine if s.severity is Severity.ERROR]
    critical = [s for _, s in mine if s.severity is Severity.CRITICAL]
    authoritative = [s for s in critical if policy.may_reject(_name(s), s.kind)]
    unknown = [s for s in critical if not policy.knows(_name(s))]
    reject = (_why("error", errors) + _why("critical", authoritative)
              + _why("critical from unknown source", unknown))

    def out(verdict: Verdict, reasons: list[str]) -> FileVerdict:
        return FileVerdict(path, verdict, reasons, block_hash=bool(authoritative))

    if reject:
        return out(Verdict.REJECT, reject)

    suspicious = [s for _, s in mine if s.severity is Severity.SUSPICIOUS] + critical
    safe = f["format"] in SAFE_FORMATS
    if safe:
        if not any(s.kind == "skipped_safe_format" for _, s in mine):
            return out(Verdict.REJECT, ["no static record for this file"])
        if f["risk"] != "low":
            return out(Verdict.REJECT, [f"anomalous {f['format']}: {f.get('note') or f['risk']}"])
        if not suspicious:
            return out(Verdict.ACCEPT, [])
    else:
        authority = policy.require_authority_coverage
        if authority and not any(st == STATIC_STAGE and _name(s) == authority and s.kind == "scanned"
                                 for st, s in mine):
            return out(Verdict.REJECT, [f"not analysed by {authority}"])

    why = _why("suspicious", suspicious) or [f"{f['format']} can carry code"]
    if policy.mode == "static_only":
        return out(Verdict(policy.static_only_needs_dynamic), why + ["static_only mode"])
    if not has_dynamic:
        return out(Verdict.NEEDS_DYNAMIC, why)
    if not dynamic_done or not any(st == policy.dynamic_stage and s.kind == "observed" for st, s in mine):
        return out(Verdict.REJECT, ["dynamic analysis incomplete for this file"])
    seen = [s for st, s in mine if st == policy.dynamic_stage and s.severity is not Severity.INFO]
    if seen:
        return out(Verdict(policy.dynamic_suspicious), _why("dynamic", seen))
    return out(Verdict.CONVERT_ONLY, why + ["dynamic analysis clean"])


def decide(store: Store, registry: Registry, audit: AuditLog, intake_id: str,
           policy: Policy | None = None, actor: str = "modgate-decide") -> Decision:
    row = registry.get(intake_id)
    if row is None:
        raise DecisionStateError(f"unknown intake: {intake_id}")
    if row["status"] != Status.SCANNING.value:
        raise DecisionStateError(f"intake {intake_id} is {row['status']}; decide only runs on SCANNING")
    policy = policy or load_policy()
    t0 = time.monotonic()
    try:
        problems = verify(store, registry, intake_id)
    except Exception as e:  # fail closed
        problems = [f"verification failed: {type(e).__name__}: {e}"]
    decision = evaluate(registry.files(intake_id), load_with_stage(registry, intake_id), problems, policy)
    ms = int((time.monotonic() - t0) * 1000)
    registry.record_decision(intake_id, decision.verdict.value, policy.sha256,
                             {**decision.to_dict(), "duration_ms": ms})
    audit.append("decide", {"id": intake_id, "verdict": decision.verdict.value, "mode": policy.mode,
                            "policy_sha256": policy.sha256, "duration_ms": ms})
    new = _NEXT_STATUS.get(decision.verdict)
    if new is not None:
        reason = f"decision: {decision.verdict.value} (policy {policy.version})"
        block = [v.path for v in decision.files if v.block_hash]
        old = registry.set_status(intake_id, new, actor, reason, block=block)
        audit.append("status", {"id": intake_id, "from": old.value, "to": new.value,
                                "actor": actor, "reason": reason})
    return decision
