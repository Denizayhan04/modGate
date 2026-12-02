---
name: modgate-stage
description: Use when adding or changing a ModGate pipeline stage (static, sandbox, decide, convert, sign, release, bench) — covers the Signal contract, status transitions, audit logging, fail-closed handling and required tests.
---

# Adding a ModGate pipeline stage

Every stage follows the same contract so stages stay independent and the paper can
measure each one's contribution (ablation).

## 1. Inputs

- Read intake metadata only through `Registry` (`get`, `files`) and file bytes through
  `Store.files_dir(intake_id) / file["path"]`.
- Call `intake.verify(store, registry, intake_id)` first. Any problem → emit an `ERROR`
  signal and stop; never analyse a quarantined copy that no longer matches its hash.

## 2. Outputs are signals, not verdicts

- Emit `Signal` objects (see `src/modgate/signals.py`): `source` (tool name + pinned
  version, e.g. `picklescan@<ver>` or `modgate.opcode@1`), `severity`
  (`CRITICAL` / `SUSPICIOUS` / `INFO` / `ERROR`), `file` (intake-relative path),
  `kind` (short snake_case category), `evidence` (JSON-serialisable dict).
- Persist with `signals.record(registry, intake_id, stage, signals)` (e.g. `stage="static"`) in one
  transaction. It replaces that stage's earlier signals for the intake, so re-running a stage is
  idempotent; other stages' signals are untouched. Read back with `signals.load(registry, intake_id, stage=None)`.
- Only `decide/` turns signals into ACCEPT / CONVERT_ONLY / REJECT.

## 3. Status transitions

- Move the intake with `Registry.set_status(...)` using an allowed edge from
  `registry.TRANSITIONS`. Add a new edge only if the stage truly needs it, and add a
  test for it.
- After every transition append an audit entry:
  `audit.append("status", {"id", "from", "to", "actor", "reason"})`.

## 4. Fail-closed

- Wrap external work (subprocess, sandbox, network-less I/O) with a timeout.
- Exceptions, timeouts, non-zero exits, unparsable output → `ERROR` signal with the
  stderr tail / exception text in `evidence`. Never return "no findings" on failure.

## 5. Tests (required)

- Unit tests with synthetic samples from `tests/conftest.py` (see `test-samples` skill).
- At least: happy path, one malicious-looking sample, one tool failure → `ERROR`,
  idempotency (running twice does not duplicate signals), audit chain still verifies.
- Never read `data/heldout/`.

## 6. Timing

- Record wall-clock duration per file and per stage in `evidence["duration_ms"]`;
  the paper reports mean / median / p90 / max per stage.
