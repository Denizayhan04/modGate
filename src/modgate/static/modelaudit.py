"""modelaudit wrapper (promptfoo/modelaudit, run from its own venv).

Command: ``modelaudit scan --no-cache --no-triage -f json -o <report.json> <file>``.
``--no-triage`` keeps documentation findings from being sent to an LLM provider, and the
subprocess environment sets ``PROMPTFOO_DISABLE_TELEMETRY=1`` / ``NO_ANALYTICS=1`` because
modelaudit ships opt-out PostHog telemetry. modelaudit sniffs file content, so the
file extension matters little to it.

Exit codes (documented in ``modelaudit scan --help`` of modelaudit 0.2.59, "Exit codes"):
    0  success, no security issues
    1  security issues found (scan completed) ("found issues")
    2  errors occurred during scanning
Anything else -> ERROR.

Severity mapping (issue ``severity`` in the JSON report):
    critical                    -> CRITICAL   kind=modelaudit_issue
    warning                     -> SUSPICIOUS kind=modelaudit_issue
    analysis-limit findings (probe/byte limit exceeded, nested analysis did not complete;
    no callable named), whatever their level
                                -> SUSPICIOUS kind=incomplete_coverage
    info / debug                -> not emitted (e.g. S902 notices); counted in evidence
    ``has_errors`` true / exit 2 -> ERROR      kind=scan_error
    ``incomplete_coverage`` true  -> SUSPICIOUS kind=incomplete_coverage
        (how to treat partial analysis is an open question for ``decide/``)
        (``success`` is NOT used: it is false whenever any check failed, i.e. on findings)
    ``files_scanned`` == 0      -> INFO not_scanned + ERROR
    otherwise                   -> INFO       kind=scanned
Unknown severity strings are treated as CRITICAL (never downgraded silently).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..signals import Severity, Signal
from .external import ExternalScanner, RunResult, ScanFailure, tail

_SEVERITY = {
    "critical": Severity.CRITICAL,
    "warning": Severity.SUSPICIOUS,
}
_IGNORED = {"info", "debug"}
# "I stopped looking" is not "I found something dangerous".
_LIMIT_MESSAGE = re.compile(
    r"probe candidate limit exceeded|exceeds deep-scan byte limit|analysis did not complete")
_CALLABLE_KEYS = ("module", "name", "associated_global", "import_reference", "pattern")


def _is_analysis_limit(issue: dict) -> bool:
    details = issue.get("details") or {}
    if any(details.get(k) for k in _CALLABLE_KEYS):  # names a callable: a real finding
        return False
    return bool(details.get("analysis_incomplete")) or bool(_LIMIT_MESSAGE.search(str(issue.get("message", ""))))


class ModelAuditScanner(ExternalScanner):
    name = "modelaudit"
    dist = "modelaudit"
    uses_report_file = True

    def build_command(self, target: Path, report: Path | None) -> list[str]:
        assert report is not None
        return [str(self.binary()), "scan", "--no-cache", "--no-triage", "-f", "json",
                "-o", str(report), str(target)]

    def parse(self, run: RunResult, rel: str) -> list[Signal]:
        if run.exit_code not in (0, 1, 2):
            raise ScanFailure("unexpected_exit_code")
        if not run.report:
            raise ScanFailure("missing_report")
        try:
            data = json.loads(run.report)
            issues = data["issues"]
            files_scanned = int(data["files_scanned"])
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as e:
            raise ScanFailure("unparsable_report", detail=str(e), report_tail=tail(run.report)) from e

        out: list[Signal] = []
        ignored = 0
        for it in issues:
            level = str(it.get("severity", "")).lower()
            if level in _IGNORED:
                ignored += 1
                continue
            sev, kind = _SEVERITY.get(level, Severity.CRITICAL), "modelaudit_issue"
            if _is_analysis_limit(it):
                sev, kind = Severity.SUSPICIOUS, "incomplete_coverage"
            pos = re.search(r"\(pos \d+\)|\([^()]*at pos \d+\)", str(it.get("location", "")))
            out.append(self.sig(rel, sev, kind, run, rule_code=it.get("rule_code"),
                                message=str(it.get("message", ""))[:500], severity=level,
                                check_type=it.get("type"), details=it.get("details", {}),
                                **({"location": pos.group(0)[1:-1]} if pos else {})))
        problems = []
        if run.exit_code == 2:
            problems.append("tool_exit_2")
        if data.get("has_errors"):
            problems.append("has_errors")
        if problems:
            out.append(self.sig(rel, Severity.ERROR, "scan_error", run, reason="tool_reported_problem",
                                problems=problems, stderr_tail=tail(run.stderr)))
        if data.get("incomplete_coverage"):
            out.append(self.sig(rel, Severity.SUSPICIOUS, "incomplete_coverage", run,
                                failed_checks=data.get("failed_checks"),
                                total_checks=data.get("total_checks")))
        if files_scanned == 0:
            out.append(self.sig(rel, Severity.ERROR, "unsupported_format", run, reason="no_files_scanned"))
        out.append(self.coverage(rel, run, files_scanned > 0, files_scanned=files_scanned,
                                 scanners=data.get("scanner_names", []), ignored_info=ignored))
        return out
