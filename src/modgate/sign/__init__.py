"""Signing stage: SIGNING -> (signed release directory). Nothing here loads a model.

``modgate sign <id>`` builds ``release/<id>/`` from what the decision allows, writes ``attestation.json`` into it, and
signs the whole directory with OpenSSF model_signing (key-based). The signature sits outside the directory:
``signatures/<id>/model.sig``. What is released:

* CONVERT_ONLY: the sandbox's safetensors for every non-safe file (checked against the ``conversions`` record),
  never the original; safetensors/text files already in the intake pass through.
* ACCEPT: the original files.

The attestation (an in-toto v1 statement) binds the release files to the intake manifest digest, the decision, the
SHA-256 of the policy file that produced it, and the sequence number and hash of the last audit-log entry written
before signing. ``verify-signature`` re-checks the signature, the attestation against the registry, and that audit
entry in an intact chain. The intake stays in SIGNING: RELEASED means published, which is the (separate) release stage.
"""
from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from ..audit import AuditLog
from ..intake import IntakeError, verify
from ..registry import Registry, Status
from ..sandbox.stage import SAFE_FORMATS
from ..store import Store
from ..util import canonical_json, sha256_file, utcnow_iso
from .tool import ModelSigningTool, SignToolError

__all__ = ["ModelSigningTool", "SignToolError", "SignError", "SignStateError", "SignResult", "VerifyResult",
           "sign", "verify_signature", "release_dir", "signature_path", "ATTESTATION"]

ATTESTATION = "attestation.json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://modgate.invalid/attestation/v1"


class SignStateError(Exception):
    """The intake is not in a state that allows signing."""


class SignError(Exception):
    """Signing was refused; the intake stays in SIGNING and nothing was recorded as signed."""


@dataclass
class SignResult:
    intake_id: str
    release: Path
    signature: Path
    files: list[str] = field(default_factory=list)
    attestation_sha256: str = ""
    tool: str = ""


@dataclass
class VerifyResult:
    intake_id: str
    ok: bool
    problems: list[str] = field(default_factory=list)


def release_dir(store: Store, intake_id: str) -> Path:
    return store.root / "release" / intake_id


def signature_path(store: Store, intake_id: str) -> Path:
    return store.root / "signatures" / intake_id / "model.sig"


def _rmtree(path: Path) -> None:
    if path.exists():
        for p in (path, *path.rglob("*")):
            if p.is_dir() and not p.is_symlink():
                p.chmod(0o700)
        shutil.rmtree(path)


def _release_plan(store: Store, registry: Registry, intake_id: str, verdict: str) -> list[dict]:
    """(release name, source file, entry) for every file; raises SignError on anything that does not add up."""
    conv = {c["path"]: c for c in registry.conversions(intake_id)}
    plan: list[dict] = []
    names: set[str] = set()
    for f in registry.files(intake_id):
        c = conv.get(f["path"])
        if f["format"] in SAFE_FORMATS or verdict == "ACCEPT":
            c = None
            src, name = store.files_dir(intake_id) / f["path"], f["path"]
        else:
            if c is None:
                raise SignError(f"{f['path']}: not safe and has no conversion (only a safetensors conversion "
                                "may be released)")
            if c["source_sha256"] != f["sha256"] or not c["equivalent"]:
                raise SignError(f"{f['path']}: conversion record is not valid (source hash / equivalence)")
            src = store.root / c["output_path"]
            name = PurePosixPath(f["path"]).with_suffix(".safetensors").as_posix()
        if name in names or name == ATTESTATION:
            raise SignError(f"release name collision: {name}")
        names.add(name)
        plan.append({"name": name, "src": src, "source_path": f["path"], "source_sha256": f["sha256"],
                     "converted": c is not None, "expect": c["output_sha256"] if c else f["sha256"]})
    if not plan:
        raise SignError("the intake has no files")
    return plan


def sign(store: Store, registry: Registry, audit: AuditLog, intake_id: str, tool: ModelSigningTool,
         private_key: Path, public_key: Path, actor: str = "modgate-sign") -> SignResult:
    row = registry.get(intake_id)
    if row is None:
        raise IntakeError(f"unknown intake: {intake_id}")
    if row["status"] != Status.SIGNING.value:
        raise SignStateError(f"intake {intake_id} is {row['status']}; signing needs SIGNING")
    if not Path(private_key).is_file() or not Path(public_key).is_file():
        raise SignError("signing key pair not found (run `modgate keygen`, or pass --key / --public-key)")
    decision = registry.get_decision(intake_id)
    if decision is None or decision["verdict"] not in ("ACCEPT", "CONVERT_ONLY"):
        raise SignError(f"latest decision is {decision['verdict'] if decision else 'missing'}; only ACCEPT or "
                        "CONVERT_ONLY intakes are signed")
    problems = verify(store, registry, intake_id)
    if problems:
        raise SignError("quarantine verification failed: " + "; ".join(problems))

    plan = _release_plan(store, registry, intake_id, decision["verdict"])
    out = release_dir(store, intake_id)
    sig = signature_path(store, intake_id)
    _rmtree(out)
    _rmtree(sig.parent)
    out.mkdir(parents=True, mode=0o700)
    try:
        subjects = []
        for item in plan:
            dest = out / item["name"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(item["src"], dest)
            digest = sha256_file(dest)
            if digest != item["expect"]:
                raise SignError(f"{item['name']}: changed between the record and the release copy")
            subjects.append({"name": item["name"], "digest": {"sha256": digest}})
        last = audit.last()
        statement = {
            "_type": STATEMENT_TYPE,
            "subject": subjects,
            "predicateType": PREDICATE_TYPE,
            "predicate": {
                "intake_id": intake_id,
                "manifest_digest": row["manifest_digest"],
                "decision": {"verdict": decision["verdict"], "policy_sha256": decision["policy_sha256"]},
                "policy_sha256": decision["policy_sha256"],
                "audit": {"seq": last["seq"] if last else 0, "last_hash": last["hash"] if last else None},
                "files": [{"release": i["name"], "source": i["source_path"], "source_sha256": i["source_sha256"],
                           "converted": i["converted"]} for i in plan],
                "signer_tool": tool.describe(),
                "created": utcnow_iso(),
            },
        }
        (out / ATTESTATION).write_bytes(canonical_json(statement) + b"\n")
        tool.sign(out, sig, Path(private_key))
    except (SignToolError, SignError, OSError) as e:
        _rmtree(out)
        _rmtree(sig.parent)
        audit.append("sign", {"id": intake_id, "ok": False, "reason": str(e)[:500]})
        raise SignError(str(e)) from e

    for p in out.rglob("*"):
        p.chmod(0o444 if p.is_file() else 0o555)
    out.chmod(0o555)
    att = sha256_file(out / ATTESTATION)
    registry.record_signature(intake_id, out.relative_to(store.root).as_posix(),
                              sig.relative_to(store.root).as_posix(), sha256_file(Path(public_key)), att,
                              tool.describe())
    audit.append("sign", {"id": intake_id, "ok": True, "tool": tool.describe(), "attestation_sha256": att,
                          "files": [s["name"] for s in subjects],
                          "audit_seq_bound": statement["predicate"]["audit"]["seq"]})
    return SignResult(intake_id, out, sig, [s["name"] for s in subjects], att, tool.describe())


def verify_signature(store: Store, registry: Registry, audit: AuditLog, intake_id: str, tool: ModelSigningTool,
                     public_key: Path) -> VerifyResult:
    rec = registry.get_signature(intake_id)
    if rec is None:
        raise IntakeError(f"intake {intake_id} has no recorded signature")
    problems: list[str] = []
    out, sig = store.root / rec["release_path"], store.root / rec["signature_path"]
    pub = Path(public_key)
    if not pub.is_file():
        return VerifyResult(intake_id, False, [f"public key not found: {pub}"])
    if sha256_file(pub) != rec["public_key_sha256"]:
        problems.append("public key differs from the one recorded when the release was signed")
    if not out.is_dir() or not sig.is_file():
        problems.append("release directory or signature file is missing")
        return VerifyResult(intake_id, False, problems)
    why = tool.verify(out, sig, pub)
    if why is not None:
        problems.append(f"signature does not verify: {why}")

    att_path = out / ATTESTATION
    if not att_path.is_file():
        problems.append("attestation.json is missing")
        return VerifyResult(intake_id, False, problems)
    if sha256_file(att_path) != rec["attestation_sha256"]:
        problems.append("attestation.json differs from the recorded hash")
    try:
        st = json.loads(att_path.read_text(encoding="utf-8"))
        pred = st["predicate"]
        on_disk = {str(p.relative_to(out)): sha256_file(p) for p in out.rglob("*") if p.is_file() and p != att_path}
        claimed = {s["name"]: s["digest"]["sha256"] for s in st["subject"]}
        if on_disk != claimed:
            problems.append("release files do not match the attestation subjects")
        row, decision = registry.get(intake_id), registry.get_decision(intake_id)
        if row is None or pred["manifest_digest"] != row["manifest_digest"]:
            problems.append("attestation manifest digest does not match the intake")
        if decision is None or pred["decision"] != {"verdict": decision["verdict"],
                                                    "policy_sha256": decision["policy_sha256"]}:
            problems.append("attestation decision/policy does not match the registry")
        problems += _check_audit_anchor(audit, pred["audit"])
    except (KeyError, TypeError, ValueError, OSError) as e:
        problems.append(f"attestation is malformed: {type(e).__name__}: {e}")
    return VerifyResult(intake_id, not problems, problems)


def _check_audit_anchor(audit: AuditLog, anchor: dict) -> list[str]:
    chain = audit.verify()
    if chain:
        return [f"audit chain broken: {chain[0]}"]
    seq, want = anchor["seq"], anchor["last_hash"]
    if not seq:
        return [] if want is None else ["audit anchor is inconsistent"]
    for _, raw in audit.entries():
        e = json.loads(raw)
        if e["seq"] == seq:
            return [] if e["hash"] == want else [f"audit entry {seq} has a different hash than attested"]
    return [f"audit entry {seq} named in the attestation is not in the log"]
