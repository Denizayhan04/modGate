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
Signals of the observe stage (full-load behaviour run) are recorded but ignored unless the policy sets
``use_observe``; then observe is a second required dynamic stage judged by exactly the same rules.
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
    if not policy.use_observe:      # observe results are recorded but do not take part in decisions
        staged = [(st, s) for st, s in staged if st != policy.observe_stage]
    dyn_stages = [policy.dynamic_stage] + ([policy.observe_stage] if policy.use_observe else [])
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

    present = {st for st, _ in staged if st in dyn_stages}
    complete = {st for st, s in staged if st in dyn_stages and s.kind == "stage_complete"}
    verdicts = [_file_verdict(f, staged, dyn_stages, present, complete, policy) for f in files]
    if problems:                    # the quarantine cannot be trusted, so neither can a hash match
        for v in verdicts:
            v.block_hash = False
    worst = max((v.verdict for v in verdicts), key=_ORDER.index, default=Verdict.REJECT)
    if reasons:
        worst = Verdict.REJECT
    return Decision(worst, verdicts, reasons, policy.mode, policy.version, policy.sha256)


def _file_verdict(f: dict, staged, dyn_stages: list[str], present: set[str], complete: set[str],
                  policy: Policy) -> FileVerdict:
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
    if not set(dyn_stages) <= present:      # a required dynamic stage has not run yet
        return out(Verdict.NEEDS_DYNAMIC, why)
    if not set(dyn_stages) <= complete or not all(
            any(st == d and s.kind == "observed" for st, s in mine) for d in dyn_stages):
        return out(Verdict.REJECT, ["dynamic analysis incomplete for this file"])
    seen = [s for st, s in mine if st in dyn_stages and s.severity is not Severity.INFO]
    if seen:
        return out(Verdict(policy.dynamic_suspicious), _why("dynamic", seen))
    return out(Verdict.CONVERT_ONLY, why + ["dynamic analysis clean"])


# --- detector profile (v2): an alarm or no alarm, nothing else --------------------------------------------------

@dataclass
class DetectorFile:
    path: str
    static_alarm: bool = False
    dynamic_alarm: bool = False
    columns: dict[str, list[str]] = field(default_factory=dict)     # what was seen but is NOT an alarm
    static_covered: bool = True         # the alarm source scanned the file
    dynamic_covered: bool = True        # the observe run observed it (or the format is not run in observe)
    reasons: list[str] = field(default_factory=list)                # why it alarmed

    @property
    def alarm(self) -> bool:
        return self.static_alarm or self.dynamic_alarm


@dataclass
class DetectorResult:
    files: list[DetectorFile]
    policy_version: str
    policy_sha256: str

    @property
    def static_alarm(self) -> bool:
        return any(f.static_alarm for f in self.files)

    @property
    def dynamic_alarm(self) -> bool:
        return any(f.dynamic_alarm for f in self.files)

    @property
    def alarm(self) -> bool:
        return self.static_alarm or self.dynamic_alarm

    def column(self, name: str) -> bool:
        return any(f.columns.get(name) for f in self.files)

    def covered(self, part: str = "both") -> bool:
        """Did the part(s) of the detector that ``part`` names ("static", "dynamic", "both") examine every file?"""
        return all((f.static_covered or part == "dynamic") and (f.dynamic_covered or part == "static")
                   for f in self.files)


RESOURCE_LIMIT_KINDS = frozenset({"trace_limit", "resource_limit"})


def evaluate_detector(files: list[dict], staged: list[tuple[str, Signal]], policy: Policy) -> DetectorResult:
    """The "detector" profile: pure like ``evaluate``; it gives an alarm, never a verdict on releasing a file.

    Alarm = a CRITICAL ``policy.detector.static_kinds`` finding of the static source that is not a code-object
    constructor (``static_alarm``), or a CRITICAL finding of a ``dynamic_sources`` source in the observe stage
    (``dynamic_alarm``). Everything else never alarms and is only recorded per file in separate columns:

    external_critical  CRITICAL from any other static source (picklescan, modelscan, fickling, modelaudit)
    error              any ERROR signal, in any stage
    coverage_missing   a required analyzer or the alarm source did not scan the file, or the observe run did not
                       observe a file of ``observe_formats``
    load_failed        the observe run could not load the file
    code_object        CRITICAL import of a code-object constructor (cloudpickle, dill): bytecode inside the file
    unlisted_core_import  CRITICAL stdlib/numpy import on no list; an alarm only when ``namespace_rule`` is on
    resource_limit     the sandbox run hit its memory or trace-log limit (also counted in ``error``)
    """
    prof = policy.detector
    if prof is None:
        raise ValueError("this policy has no detector profile")
    done = [s for st, s in staged if st == STATIC_STAGE and s.kind == "stage_complete"]
    ran = set(done[-1].evidence.get("analyzers", {})) if done else set()
    out: list[DetectorFile] = []
    for f in files:
        path, fmt = f["path"], f["format"]
        mine = [(st, s) for st, s in staged if s.file == path]
        d = DetectorFile(path)

        def note(col: str, why: str, d: DetectorFile = d) -> None:
            d.columns.setdefault(col, []).append(why)

        for st, s in mine:
            name = _name(s)
            if s.severity is Severity.ERROR:
                note("error", f"{st}: {s.source} {s.kind}")
                if s.kind in RESOURCE_LIMIT_KINDS:
                    note("resource_limit", f"{st}: {s.kind}")
            if st == STATIC_STAGE and s.severity is Severity.CRITICAL:
                if name == prof.static_source and s.kind in prof.alarm_kinds:
                    if prof.is_code_object(s.evidence.get("module"), s.evidence.get("name")):
                        note("code_object", f"{s.evidence.get('module')}.{s.evidence.get('name')}")
                    else:
                        d.static_alarm = True
                        d.reasons.append(f"{s.source} {s.kind} {s.evidence.get('module')}.{s.evidence.get('name')}")
                elif name == prof.static_source and s.kind == prof.namespace_kind:   # rule off: report only
                    note("unlisted_core_import", f"{s.evidence.get('module')}.{s.evidence.get('name')}")
                elif name != prof.static_source:
                    note("external_critical", f"{s.source} {s.kind}")
            elif st == prof.dynamic_stage:
                if s.severity is Severity.CRITICAL and name in prof.dynamic_sources:
                    d.dynamic_alarm = True
                    d.reasons.append(f"{s.source} {s.kind} {s.evidence.get('message') or ''}".strip())
                elif s.kind == "load_failed":
                    note("load_failed", s.evidence.get("blocked_global") or s.evidence.get("kind") or "load_failed")
                    if s.evidence.get("kind") == "out_of_memory":     # the guest itself reported MemoryError
                        note("resource_limit", "observe: guest MemoryError")
        if fmt not in SAFE_FORMATS:
            if not any(st == STATIC_STAGE and _name(s) == prof.static_source and s.kind == "scanned" for st, s in mine):
                note("coverage_missing", f"not analysed by {prof.static_source}")
                d.static_covered = False
            if fmt in prof.observe_formats and not any(
                    st == prof.dynamic_stage and s.kind == "observed" for st, s in mine):
                note("coverage_missing", "observe run did not complete")
                d.dynamic_covered = False
        if not done:
            note("coverage_missing", "static stage did not complete")
            d.static_covered = False
        elif missing := set(policy.required_analyzers) - ran:
            note("coverage_missing", "analyzers did not run: " + ", ".join(sorted(missing)))
        out.append(d)
    return DetectorResult(out, policy.version, policy.sha256)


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
