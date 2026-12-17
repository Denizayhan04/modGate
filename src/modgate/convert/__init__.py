"""Conversion stage: CONVERTING -> SIGNING.

The conversion itself runs in the sandbox (``modgate sandbox`` in convert mode: torch.load with
weights_only=True inside gVisor, safetensors written, reloaded and compared tensor by tensor). The sandbox
stage stores each output under ``converted/<intake>/`` and records its SHA-256 and the equivalence result in the
``conversions`` table. This stage never loads a model. It re-checks, at the moment the intake leaves CONVERTING,
that what would be released is exactly what the sandbox produced:

* the decision is CONVERT_ONLY and the quarantined copy still verifies;
* every file that is not already safe (safetensors/text) has a conversion row marked equivalent;
* the stored output still exists and has the recorded SHA-256 and size.

Anything else is fail-closed: the intake is REJECTED with the reasons in the audit log.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..audit import AuditLog
from ..intake import IntakeError, verify
from ..registry import Registry, Status
from ..sandbox.stage import SAFE_FORMATS
from ..store import Store
from ..util import sha256_file


class ConvertStateError(Exception):
    """The intake is not in a state that allows finalizing the conversion."""


@dataclass
class ConvertResult:
    intake_id: str
    ok: bool
    outputs: list[dict] = field(default_factory=list)
    passthrough: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def finalize(store: Store, registry: Registry, audit: AuditLog, intake_id: str,
             actor: str = "modgate-convert") -> ConvertResult:
    row = registry.get(intake_id)
    if row is None:
        raise IntakeError(f"unknown intake: {intake_id}")
    if row["status"] != Status.CONVERTING.value:
        raise ConvertStateError(f"intake {intake_id} is {row['status']}; conversion is finalized from CONVERTING")

    problems: list[str] = []
    decision = registry.get_decision(intake_id)
    if decision is None or decision["verdict"] != "CONVERT_ONLY":
        problems.append(f"latest decision is {decision['verdict'] if decision else 'missing'}, not CONVERT_ONLY")
    try:
        problems += [f"quarantine: {p}" for p in verify(store, registry, intake_id)]
    except Exception as e:  # fail closed
        problems.append(f"verification failed: {type(e).__name__}: {e}")

    conv = {c["path"]: c for c in registry.conversions(intake_id)}
    outputs, passthrough = [], []
    files = registry.files(intake_id)
    for f in files:
        if f["format"] in SAFE_FORMATS:
            passthrough.append(f["path"])
            continue
        c = conv.get(f["path"])
        if c is None:
            problems.append(f"{f['path']}: no conversion recorded")
            continue
        if c["source_sha256"] != f["sha256"]:
            problems.append(f"{f['path']}: conversion belongs to a different source hash")
        if not c["equivalent"]:
            problems.append(f"{f['path']}: equivalence check did not pass")
        out = store.root / c["output_path"]
        if not out.is_file():
            problems.append(f"{f['path']}: converted file is missing")
        elif out.stat().st_size != c["output_bytes"] or sha256_file(out) != c["output_sha256"]:
            problems.append(f"{f['path']}: converted file changed after the sandbox produced it")
        outputs.append({"path": f["path"], "output_path": c["output_path"], "output_sha256": c["output_sha256"],
                        "output_bytes": c["output_bytes"], "equivalent": bool(c["equivalent"]),
                        "tensor_count": c["tensor_count"]})
    extra = sorted(set(conv) - {f["path"] for f in files})
    problems += [f"{p}: conversion for a file that is not in the intake" for p in extra]
    if not outputs and not problems:
        problems.append("nothing was converted")

    ok = not problems
    new = Status.SIGNING if ok else Status.REJECTED
    reason = ("conversion verified" if ok else "conversion failed: " + "; ".join(problems))[:500]
    audit.append("convert", {"id": intake_id, "ok": ok, "outputs": outputs, "passthrough": passthrough,
                              "problems": problems})
    old = registry.set_status(intake_id, new, actor, reason)
    audit.append("status", {"id": intake_id, "from": old.value, "to": new.value, "actor": actor, "reason": reason})
    return ConvertResult(intake_id, ok, outputs, passthrough, problems)
