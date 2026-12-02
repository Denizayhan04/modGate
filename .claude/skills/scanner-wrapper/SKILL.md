---
name: scanner-wrapper
description: Use when integrating an external model scanner (picklescan, modelscan, fickling, modelaudit or another) into ModGate's static stage — isolation, version pinning, output parsing into Signals, error handling and fixture tests.
---

# Wrapping an external scanner

## Isolation and pinning

- Each scanner lives in its own virtualenv under `tools/venvs/<name>/`, created by
  `tools/setup_scanners.sh` from `tools/requirements-<name>.txt` (pinned with
  `--require-hashes`). Never import a scanner into the ModGate process.
- Call it with `subprocess.run([...], capture_output=True, timeout=..., check=False)`,
  passing the file path as an argument (no shell, no string interpolation).
- Discover the version once (`<tool> --version` or `pip show`) and put it in
  `Signal.source` as `name@version`.

## Output parsing

- Prefer the tool's machine-readable output (JSON) if it has one; check its `--help`.
  Otherwise parse text defensively with tests.
- Map findings to severities:
  - tool says dangerous / malicious / critical → `CRITICAL`
  - tool says suspicious / warning / unknown global → `SUSPICIOUS`
  - informational → `INFO`
- Put the raw finding (imported callable, opcode position, rule id) in `evidence`.
- Record the mapping table in the wrapper's docstring — the paper must document it.

## Failure handling (fail-closed)

Emit an `ERROR` signal for: timeout, non-zero exit that is not the tool's documented
"found issues" code, empty/unparsable output, "unsupported format", tool crash.
Include the last ~2 KB of stderr in `evidence`.

## Coverage bookkeeping

Also emit an `INFO` signal `kind="scanned"` or `kind="not_scanned"` per file, so the
benchmark can report scan coverage (DITTO showed ModelScan scanned only ~79% of
its benchmark — coverage is a metric, not a footnote).

## Tests

- Store small captured outputs in `tests/fixtures/<tool>/` and unit-test the parser
  against them (no tool needed in CI).
- One integration test per tool marked `@pytest.mark.scanner`, skipped if the venv
  is missing, run on synthetic samples only.
