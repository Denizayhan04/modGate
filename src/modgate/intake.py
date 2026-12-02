"""Stage 1 - quarantine and registration.

  1. Walk the submitted file/directory without following symlinks; refuse
     symlinks, devices, FIFOs and unsafe names.
  2. Stream-copy every file into a private staging dir, hashing the exact
     bytes that are written (so the hash describes what we stored, not what
     the source looked like a moment earlier).
  3. Detect formats on the *quarantined copy* (bytes only, no unpickling).
  4. Build the manifest + manifest digest, check against known-bad hashes.
  5. In one DB transaction: register, atomically move staging -> quarantine,
     make it read-only. Then write the audit entry.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import stat
import unicodedata
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .audit import AuditLog
from .formats import Risk, detect, max_risk
from .registry import Registry, Status
from .store import Store
from .util import CHUNK, canonical_json, sha256_file

MANIFEST_SCHEMA = "modgate.intake/v1"
DEFAULT_MAX_FILES = 10_000
DEFAULT_MAX_BYTES = 500 * 1024**3
FREE_SPACE_MARGIN = 1 * 1024**3


class IntakeError(Exception):
    pass


@dataclass
class FileEntry:
    path: str
    size: int
    sha256: str
    format: str
    risk: str
    note: str | None = None


@dataclass
class IntakeResult:
    id: str
    status: str
    received_at: str
    original_name: str
    source: str | None
    submitter: str | None
    file_count: int
    total_bytes: int
    manifest_digest: str
    max_risk: str
    files: list[FileEntry]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# --- helpers -----------------------------------------------------------------

def new_intake_id(now: datetime) -> str:
    return now.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)


def manifest_digest(entries: list[FileEntry]) -> str:
    """Digest over (path, size, sha256) of all files, order-independent."""
    items = sorted(({"path": e.path, "size": e.size, "sha256": e.sha256} for e in entries),
                   key=lambda d: d["path"])
    return hashlib.sha256(canonical_json(items)).hexdigest()


def _check_rel(rel: str) -> None:
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise IntakeError(f"unsafe path: {rel!r}")
    for ch in rel:
        if unicodedata.category(ch) in ("Cc", "Cf") or ch == "\\":
            raise IntakeError(f"unsafe character in file name: {rel!r}")


def _collect(src: Path, max_files: int) -> list[tuple[str, Path, int]]:
    st = src.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise IntakeError(f"source is a symlink, refusing: {src}")
    if stat.S_ISREG(st.st_mode):
        _check_rel(src.name)
        return [(src.name, src, st.st_size)]
    if not stat.S_ISDIR(st.st_mode):
        raise IntakeError(f"source is not a regular file or directory: {src}")

    out: list[tuple[str, Path, int]] = []
    bad: list[str] = []
    for root, dirs, files in os.walk(src, followlinks=False):
        rootp = Path(root)
        for name in dirs + files:
            p = rootp / name
            rel = p.relative_to(src).as_posix()
            pst = p.lstat()
            if stat.S_ISLNK(pst.st_mode):
                bad.append(f"{rel} (symlink)")
            elif stat.S_ISDIR(pst.st_mode):
                continue
            elif not stat.S_ISREG(pst.st_mode):
                bad.append(f"{rel} (special file)")
            else:
                _check_rel(rel)
                out.append((rel, p, pst.st_size))
                if len(out) > max_files:
                    raise IntakeError(f"too many files (> {max_files})")
    if bad:
        raise IntakeError("refusing non-regular entries: " + ", ".join(sorted(bad)))
    if not out:
        raise IntakeError("no files to take in")
    out.sort()
    return out


def copy_and_hash(src: Path, dst: Path) -> tuple[str, int]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(src, flags)
    except OSError as e:
        raise IntakeError(f"cannot open {src}: {e}") from e
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise IntakeError(f"{src} changed into a non-regular file")
        h, n = hashlib.sha256(), 0
        with open(dst, "xb") as out:
            while buf := os.read(fd, CHUNK):
                h.update(buf)
                out.write(buf)
                n += len(buf)
            out.flush()
            os.fsync(out.fileno())
    finally:
        os.close(fd)
    return h.hexdigest(), n


def _make_readonly(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for f in filenames:
            os.chmod(Path(dirpath) / f, 0o444)
        os.chmod(dirpath, 0o555)


def force_rmtree(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, _, _ in os.walk(root):
        os.chmod(dirpath, 0o755)
    shutil.rmtree(root)


# --- main entry point --------------------------------------------------------

def intake(
    store: Store,
    registry: Registry,
    audit: AuditLog,
    src: Path | str,
    *,
    source: str | None = None,
    submitter: str | None = None,
    actor: str = "intake",
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> IntakeResult:
    src = Path(src)
    if not os.path.lexists(src):
        raise IntakeError(f"not found: {src}")

    items = _collect(src, max_files)
    total = sum(size for _, _, size in items)
    if total > max_bytes:
        raise IntakeError(f"model is {total} bytes, limit is {max_bytes}")

    store.ensure()
    if total + FREE_SPACE_MARGIN > shutil.disk_usage(store.root).free:
        raise IntakeError("not enough free disk space in the store")

    now = datetime.now(timezone.utc)
    received_at = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    iid = new_intake_id(now)
    staging = store.staging / iid
    final = store.intake_dir(iid)
    placed: Path | None = None

    try:
        files_dir = staging / "files"
        files_dir.mkdir(parents=True)

        entries: list[FileEntry] = []
        for rel, path, expected_size in items:
            dst = files_dir.joinpath(*rel.split("/"))
            dst.parent.mkdir(parents=True, exist_ok=True)
            digest, n = copy_and_hash(path, dst)
            if n != expected_size:
                raise IntakeError(f"{rel}: size changed during intake ({expected_size} -> {n})")
            d = detect(dst)
            entries.append(FileEntry(rel, n, digest, d.format.value, d.risk.value, d.note))

        mdigest = manifest_digest(entries)
        overall = max_risk(Risk(e.risk) for e in entries)

        status, reason, warnings = Status.QUARANTINED, None, []
        known_bad = registry.rejected_matches([e.sha256 for e in entries])
        if known_bad:
            status = Status.REJECTED
            hits = ", ".join(sorted({f"{m['path']} (intake {m['intake_id']})" for m in known_bad}))
            reason = f"matches previously rejected file(s): {hits}"
            warnings.append(reason)
        for prev in registry.by_digest(mdigest):
            warnings.append(f"identical content already registered as {prev['id']} ({prev['status']})")

        result = IntakeResult(
            id=iid, status=status.value, received_at=received_at, original_name=src.name,
            source=source, submitter=submitter, file_count=len(entries), total_bytes=total,
            manifest_digest=mdigest, max_risk=overall.value, files=entries, warnings=warnings,
        )

        manifest = {"schema": MANIFEST_SCHEMA, **result.to_dict()}
        manifest.pop("status")    # status lives in the registry, it changes over time
        manifest.pop("warnings")
        (staging / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

        row = {k: getattr(result, k) for k in (
            "id", "received_at", "original_name", "source", "submitter", "status",
            "file_count", "total_bytes", "manifest_digest", "max_risk")}
        with registry.transaction():
            registry.insert_intake(row, [asdict(e) for e in entries], actor, reason)
            os.rename(staging, final)
            placed = final
            _make_readonly(final)
    except BaseException:
        force_rmtree(placed or staging)
        raise

    audit.append("intake", {
        "id": iid, "status": result.status, "original_name": result.original_name,
        "source": source, "submitter": submitter, "manifest_digest": mdigest,
        "file_count": result.file_count, "total_bytes": total, "max_risk": overall.value,
        "reason": reason,
    })
    return result


def verify(store: Store, registry: Registry, intake_id: str) -> list[str]:
    """Re-hash the quarantined copy and compare with the registry."""
    row = registry.get(intake_id)
    if row is None:
        raise IntakeError(f"unknown intake: {intake_id}")
    base = store.files_dir(intake_id)
    if not base.is_dir():
        return ["quarantine directory is missing"]

    expected = {f["path"]: f for f in registry.files(intake_id)}
    problems: list[str] = []
    seen: set[str] = set()
    for root, dirs, files in os.walk(base, followlinks=False):
        for name in dirs + files:
            p = Path(root) / name
            rel = p.relative_to(base).as_posix()
            st = p.lstat()
            if stat.S_ISDIR(st.st_mode):
                continue
            if not stat.S_ISREG(st.st_mode):
                problems.append(f"{rel}: not a regular file")
            elif rel not in expected:
                problems.append(f"{rel}: unexpected file")
            else:
                seen.add(rel)
                if st.st_size != expected[rel]["size"] or sha256_file(p) != expected[rel]["sha256"]:
                    problems.append(f"{rel}: content changed (sha256 mismatch)")
    for rel in sorted(expected.keys() - seen):
        problems.append(f"{rel}: missing")

    try:
        manifest = json.loads((store.intake_dir(intake_id) / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("manifest_digest") != row["manifest_digest"]:
            problems.append("manifest.json digest differs from registry")
    except (OSError, json.JSONDecodeError):
        problems.append("manifest.json is missing or unreadable")
    return problems
