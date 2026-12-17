"""SQLite registry: one row per intake, one row per file, full status history."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from enum import Enum
from pathlib import Path

from .util import utcnow_iso


class Status(str, Enum):
    QUARANTINED = "QUARANTINED"
    SCANNING = "SCANNING"
    CONVERTING = "CONVERTING"
    SIGNING = "SIGNING"
    RELEASED = "RELEASED"
    REJECTED = "REJECTED"


# Allowed lifecycle transitions. Later stages (scan, convert, sign) use these.
TRANSITIONS: dict[Status, set[Status]] = {
    Status.QUARANTINED: {Status.SCANNING, Status.REJECTED},
    Status.SCANNING: {Status.CONVERTING, Status.SIGNING, Status.REJECTED, Status.QUARANTINED},
    Status.CONVERTING: {Status.SIGNING, Status.REJECTED},
    Status.SIGNING: {Status.RELEASED, Status.REJECTED},
    Status.RELEASED: {Status.REJECTED},  # revocation
    Status.REJECTED: set(),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS intakes (
    id              TEXT PRIMARY KEY,
    received_at     TEXT NOT NULL,
    original_name   TEXT NOT NULL,
    source          TEXT,
    submitter       TEXT,
    status          TEXT NOT NULL,
    file_count      INTEGER NOT NULL,
    total_bytes     INTEGER NOT NULL,
    manifest_digest TEXT NOT NULL,
    max_risk        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_intakes_digest ON intakes(manifest_digest);
CREATE INDEX IF NOT EXISTS idx_intakes_status ON intakes(status);

CREATE TABLE IF NOT EXISTS files (
    intake_id TEXT NOT NULL REFERENCES intakes(id),
    path      TEXT NOT NULL,
    size      INTEGER NOT NULL,
    sha256    TEXT NOT NULL,
    format    TEXT NOT NULL,
    risk      TEXT NOT NULL,
    note      TEXT,
    PRIMARY KEY (intake_id, path)
);
CREATE INDEX IF NOT EXISTS idx_files_sha ON files(sha256);

CREATE TABLE IF NOT EXISTS status_history (
    intake_id   TEXT NOT NULL REFERENCES intakes(id),
    at          TEXT NOT NULL,
    from_status TEXT,
    to_status   TEXT NOT NULL,
    actor       TEXT NOT NULL,
    reason      TEXT
);

CREATE TABLE IF NOT EXISTS signals (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    intake_id TEXT NOT NULL REFERENCES intakes(id),
    stage     TEXT NOT NULL,
    source    TEXT NOT NULL,
    severity  TEXT NOT NULL,
    file      TEXT NOT NULL,
    kind      TEXT NOT NULL,
    evidence  TEXT NOT NULL,
    at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signals_intake_stage ON signals(intake_id, stage);

CREATE TABLE IF NOT EXISTS decisions (
    intake_id     TEXT PRIMARY KEY REFERENCES intakes(id),
    verdict       TEXT NOT NULL,
    policy_sha256 TEXT NOT NULL,
    detail        TEXT NOT NULL,
    at            TEXT NOT NULL
);

-- One row per sandbox run of one file (the runsc version is part of every result).
CREATE TABLE IF NOT EXISTS sandbox_runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    intake_id     TEXT NOT NULL REFERENCES intakes(id),
    path          TEXT NOT NULL,
    mode          TEXT NOT NULL,
    status        TEXT NOT NULL,
    exit_code     INTEGER,
    timed_out     INTEGER NOT NULL,
    duration_ms   INTEGER NOT NULL,
    runsc_version TEXT,
    runsc_dpkg    TEXT,
    report        TEXT,
    syscalls      INTEGER NOT NULL,
    out_dir       TEXT NOT NULL,
    at            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sandbox_runs_intake ON sandbox_runs(intake_id);

-- The safetensors produced by the sandbox for one file of an intake (the thing a CONVERT_ONLY release may ship).
CREATE TABLE IF NOT EXISTS conversions (
    intake_id     TEXT NOT NULL REFERENCES intakes(id),
    path          TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    output_path   TEXT NOT NULL,
    output_sha256 TEXT NOT NULL,
    output_bytes  INTEGER NOT NULL,
    equivalent    INTEGER NOT NULL,
    tensor_count  INTEGER,
    runsc_version TEXT,
    at            TEXT NOT NULL,
    PRIMARY KEY (intake_id, path)
);

-- One signature over the release directory of an intake (files + attestation.json).
CREATE TABLE IF NOT EXISTS signatures (
    intake_id          TEXT PRIMARY KEY REFERENCES intakes(id),
    release_path       TEXT NOT NULL,
    signature_path     TEXT NOT NULL,
    public_key_sha256  TEXT NOT NULL,
    attestation_sha256 TEXT NOT NULL,
    tool               TEXT NOT NULL,
    signed_at          TEXT NOT NULL
);

-- Known-bad files: a new intake containing one of these hashes is rejected.
CREATE TABLE IF NOT EXISTS blocked_files (
    sha256    TEXT NOT NULL,
    intake_id TEXT NOT NULL REFERENCES intakes(id),
    path      TEXT NOT NULL,
    PRIMARY KEY (intake_id, path)
);
CREATE INDEX IF NOT EXISTS idx_blocked_sha ON blocked_files(sha256);
"""


class TransitionError(Exception):
    pass


class Registry:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self._conn = sqlite3.connect(str(db_path), isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        had_blocklist = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'blocked_files'").fetchone()
        self._conn.executescript(SCHEMA)
        if not had_blocklist:  # older store: keep blocking everything it had rejected
            self._conn.execute(
                "INSERT OR IGNORE INTO blocked_files SELECT f.sha256, f.intake_id, f.path FROM files f"
                " JOIN intakes i ON i.id = f.intake_id WHERE i.status = 'REJECTED'")

    def close(self):
        self._conn.close()

    @contextmanager
    def transaction(self):
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield self._conn
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        else:
            self._conn.execute("COMMIT")

    # --- writes (call inside transaction()) ---------------------------------

    def insert_intake(self, row: dict, files: list[dict], actor: str, reason: str | None):
        c = self._conn
        c.execute(
            "INSERT INTO intakes (id, received_at, original_name, source, submitter, status,"
            " file_count, total_bytes, manifest_digest, max_risk)"
            " VALUES (:id, :received_at, :original_name, :source, :submitter, :status,"
            " :file_count, :total_bytes, :manifest_digest, :max_risk)",
            row,
        )
        c.executemany(
            "INSERT INTO files (intake_id, path, size, sha256, format, risk, note)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            [(row["id"], f["path"], f["size"], f["sha256"], f["format"], f["risk"], f["note"]) for f in files],
        )
        c.execute(
            "INSERT INTO status_history VALUES (?, ?, NULL, ?, ?, ?)",
            (row["id"], row["received_at"], row["status"], actor, reason),
        )

    def set_status(self, intake_id: str, new: Status, actor: str, reason: str | None = None,
                   block: list[str] | None = None) -> Status:
        """``block`` only matters for REJECTED: the file paths whose hashes become known-bad.
        ``None`` (manual rejection) blocks every file of the intake."""
        with self.transaction() as c:
            r = c.execute("SELECT status FROM intakes WHERE id = ?", (intake_id,)).fetchone()
            if r is None:
                raise KeyError(intake_id)
            old = Status(r["status"])
            if new not in TRANSITIONS[old]:
                raise TransitionError(f"{old.value} -> {new.value} is not allowed")
            c.execute("UPDATE intakes SET status = ? WHERE id = ?", (new.value, intake_id))
            c.execute(
                "INSERT INTO status_history VALUES (?, ?, ?, ?, ?, ?)",
                (intake_id, utcnow_iso(), old.value, new.value, actor, reason),
            )
            if new is Status.REJECTED:
                for f in c.execute("SELECT sha256, path FROM files WHERE intake_id = ?", (intake_id,)).fetchall():
                    if block is None or f["path"] in block:
                        c.execute("INSERT OR IGNORE INTO blocked_files VALUES (?, ?, ?)",
                                  (f["sha256"], intake_id, f["path"]))
        return old

    def record_decision(self, intake_id: str, verdict: str, policy_sha256: str, detail: dict):
        """One row per intake (the latest decision); earlier ones remain in the audit log."""
        with self.transaction() as c:
            c.execute("INSERT OR REPLACE INTO decisions VALUES (?, ?, ?, ?, ?)",
                      (intake_id, verdict, policy_sha256, json.dumps(detail, sort_keys=True, ensure_ascii=False),
                       utcnow_iso()))

    def record_sandbox_run(self, intake_id: str, path: str, mode: str, status: str, exit_code: int | None,
                           timed_out: bool, duration_ms: int, runsc_version: str | None,
                           runsc_dpkg: str | None, report: dict | None, syscalls: int, out_dir: str) -> None:
        """Runs are kept: running the stage again adds rows, signals are replaced (see signals.record)."""
        with self.transaction() as c:
            c.execute("INSERT INTO sandbox_runs (intake_id, path, mode, status, exit_code, timed_out, duration_ms,"
                      " runsc_version, runsc_dpkg, report, syscalls, out_dir, at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (intake_id, path, mode, status, exit_code, int(timed_out), duration_ms, runsc_version,
                       runsc_dpkg, json.dumps(report, sort_keys=True, ensure_ascii=False) if report else None,
                       syscalls, out_dir, utcnow_iso()))

    def record_conversion(self, intake_id: str, path: str, source_sha256: str, output_path: str,
                          output_sha256: str, output_bytes: int, equivalent: bool, tensor_count: int | None,
                          runsc_version: str | None) -> None:
        with self.transaction() as c:
            c.execute("INSERT OR REPLACE INTO conversions VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (intake_id, path, source_sha256, output_path, output_sha256, output_bytes, int(equivalent),
                       tensor_count, runsc_version, utcnow_iso()))

    def record_signature(self, intake_id: str, release_path: str, signature_path: str, public_key_sha256: str,
                         attestation_sha256: str, tool: str) -> None:
        with self.transaction() as c:
            c.execute("INSERT OR REPLACE INTO signatures VALUES (?,?,?,?,?,?,?)",
                      (intake_id, release_path, signature_path, public_key_sha256, attestation_sha256, tool,
                       utcnow_iso()))

    def get_signature(self, intake_id: str) -> dict | None:
        r = self._conn.execute("SELECT * FROM signatures WHERE intake_id = ?", (intake_id,)).fetchone()
        return dict(r) if r else None

    def clear_conversions(self, intake_id: str) -> None:
        with self.transaction() as c:
            c.execute("DELETE FROM conversions WHERE intake_id = ?", (intake_id,))

    def conversions(self, intake_id: str) -> list[dict]:
        rows = self._conn.execute("SELECT * FROM conversions WHERE intake_id = ? ORDER BY path", (intake_id,))
        return [dict(r) for r in rows]

    def get_decision(self, intake_id: str) -> dict | None:
        r = self._conn.execute("SELECT * FROM decisions WHERE intake_id = ?", (intake_id,)).fetchone()
        return dict(r) if r else None

    # --- reads --------------------------------------------------------------

    def query(self, sql: str, params=()) -> list[sqlite3.Row]:
        """Run a read-only query (used by modules that own their own tables)."""
        return self._conn.execute(sql, params).fetchall()

    def get(self, intake_id: str) -> dict | None:
        r = self._conn.execute("SELECT * FROM intakes WHERE id = ?", (intake_id,)).fetchone()
        return dict(r) if r else None

    def files(self, intake_id: str) -> list[dict]:
        rows = self._conn.execute("SELECT * FROM files WHERE intake_id = ? ORDER BY path", (intake_id,))
        return [dict(r) for r in rows]

    def history(self, intake_id: str) -> list[dict]:
        rows = self._conn.execute(
            "SELECT * FROM status_history WHERE intake_id = ? ORDER BY rowid", (intake_id,)
        )
        return [dict(r) for r in rows]

    def list(self, status: Status | None = None) -> list[dict]:
        if status:
            rows = self._conn.execute(
                "SELECT * FROM intakes WHERE status = ? ORDER BY received_at", (status.value,)
            )
        else:
            rows = self._conn.execute("SELECT * FROM intakes ORDER BY received_at")
        return [dict(r) for r in rows]

    def rejected_matches(self, shas: list[str]) -> list[dict]:
        """Known-bad files (``blocked_files``) that share a sha256 with `shas`."""
        if not shas:
            return []
        marks = ",".join("?" * len(set(shas)))
        rows = self._conn.execute(
            f"SELECT sha256, intake_id, path FROM blocked_files WHERE sha256 IN ({marks})",
            list(set(shas)),
        )
        return [dict(r) for r in rows]

    def by_digest(self, digest: str) -> list[dict]:
        rows = self._conn.execute(
            "SELECT id, status FROM intakes WHERE manifest_digest = ? ORDER BY received_at", (digest,)
        )
        return [dict(r) for r in rows]
