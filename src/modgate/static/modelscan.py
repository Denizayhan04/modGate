"""modelscan wrapper (protectai/modelscan, run from its own venv).

Command: ``modelscan scan -r json -o <report.json> -p <file>``. The JSON report is
read from the ``-o`` file because the console banner and rich line-wrapping make
stdout unusable. modelscan picks a scanner by file *extension*, so the file is
runner exposes it under a suffix derived from the detected format (``normalize.py``).

Exit codes (verified in ``modelscan/cli.py`` of modelscan 0.8.8: the ``return 3/2/1/0``
block after ``generate_report()`` and ``sys.exit`` handling at the end of ``scan``):
    0  scan completed, no issues
    1  scan completed, issues found ("found issues")
    2  scan completed with errors (``errors`` list non-empty; issues may exist too)
    3  no supported files were scanned
    4  CLI usage error
Anything else -> ERROR.

Severity mapping (modelscan's own issue severities):
    CRITICAL, HIGH   -> CRITICAL   kind=unsafe_operator   (HIGH = network/file-IO operators)
    MEDIUM, LOW      -> SUSPICIOUS kind=unsafe_operator
    report ``errors`` entries / exit 2 / 4 / unparsable report -> ERROR kind=scan_error
    exit 3, no ``errors``     -> INFO not_scanned + ERROR unsupported_format (explicit refusal;
                                 the runner downgrades it only for ``unknown`` files)
    exit 3 with ``errors``    -> INFO not_scanned + ERROR scan_error (parse failure)
    scanned_files non-empty   -> INFO scanned
"""
from __future__ import annotations

import json
from pathlib import Path

from ..signals import Severity, Signal
from .external import ExternalScanner, RunResult, ScanFailure, tail

_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.CRITICAL,
    "MEDIUM": Severity.SUSPICIOUS,
    "LOW": Severity.SUSPICIOUS,
}


class ModelScanScanner(ExternalScanner):
    name = "modelscan"
    dist = "modelscan"
    uses_report_file = True

    def build_command(self, target: Path, report: Path | None) -> list[str]:
        assert report is not None
        return [str(self.binary()), "scan", "-r", "json", "-o", str(report), "-p", str(target)]

    def parse(self, run: RunResult, rel: str) -> list[Signal]:
        if run.exit_code not in (0, 1, 2, 3):
            raise ScanFailure("unexpected_exit_code")
        if not run.report:
            raise ScanFailure("missing_report")
        try:
            data = json.loads(run.report)
            issues = data["issues"]
            errors = data["errors"]
            scanned_files = data["summary"]["scanned"].get("scanned_files", [])
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError) as e:
            raise ScanFailure("unparsable_report", detail=str(e), report_tail=tail(run.report)) from e

        out: list[Signal] = []
        for it in issues:
            sev = _SEVERITY.get(str(it.get("severity", "")).upper())
            if sev is None:  # unknown severity string: never downgrade silently
                sev = Severity.CRITICAL
            out.append(self.sig(rel, sev, "unsafe_operator", run, module=it.get("module"),
                                operator=it.get("operator"), description=it.get("description"),
                                scanner=it.get("scanner"), severity=it.get("severity"),
                                source_member=it.get("source")))
        for er in errors:
            out.append(self.sig(rel, Severity.ERROR, "scan_error", run, reason="tool_reported_error",
                                category=er.get("category"), description=er.get("description")))
        if run.exit_code == 2 and not errors:
            out.append(self.sig(rel, Severity.ERROR, "scan_error", run, reason="tool_exit_2"))
        if (run.exit_code == 3 or not scanned_files) and not errors:
            out.append(self.sig(rel, Severity.ERROR, "unsupported_format", run,
                                reason="no_supported_files_scanned", exit_code=run.exit_code))
        out.append(self.coverage(rel, run, bool(scanned_files), scanned_files=len(scanned_files)))
        return out
