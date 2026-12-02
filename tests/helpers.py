"""Fixture loader for captured scanner output (see tests/fixtures/capture.py)."""
from __future__ import annotations

from pathlib import Path

from modgate.static.external import RunResult

FIXTURES = Path(__file__).parent / "fixtures"


def load_run(tool: str, case: str) -> tuple[RunResult, str]:
    """Return (RunResult, version) parsed from tests/fixtures/<tool>/<case>.txt."""
    text = (FIXTURES / tool / f"{case}.txt").read_text(encoding="utf-8")
    head, _, rest = text.partition("=== stdout ===\n")
    meta = {}
    for line in head.splitlines():
        if line.startswith("# ") and ": " in line:
            k, _, v = line[2:].partition(": ")
            meta[k] = v
    out, _, rest = rest.partition("\n=== stderr ===\n")
    err, sep, report = rest.partition("\n=== report ===\n")
    version = meta["tool"].split("==", 1)[1]
    return RunResult(
        exit_code=int(meta["exit_code"]), stdout=out, stderr=err,
        report=report if sep else None, target=meta["target"], duration_ms=1,
        label=meta.get("label") or None,
    ), version
