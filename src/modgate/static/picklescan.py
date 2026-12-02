"""picklescan wrapper (mmaitre314/picklescan, run from its own venv).

Command: ``picklescan -p <file>``. picklescan has no machine-readable output, so the
text log it prints to stdout is parsed (fixtures in ``tests/fixtures/picklescan/``).

Exit codes (verified in ``picklescan/cli.py`` ``main()`` of picklescan 1.0.5, the
``return 2`` / ``return 0 if scan_result.issues_count == 0 else 1`` lines):
    0  scan completed, no dangerous globals
    1  scan completed, dangerous globals found ("found issues")
    2  scan error (unhandled exception, or a pickle that parsed only partially)
Anything else -> ERROR. picklescan also exits 0 when a file is not a parseable pickle
(it only logs ``WARNING: could not parse ...``, see ``scanner.py`` scan_pickle_bytes),
so such warnings are turned into ERROR signals (fail-closed).

Severity mapping:
    ``dangerous import 'mod name' FOUND``      -> CRITICAL  kind=dangerous_import
    summary ``Suspicious globals: N`` (N>0)     -> SUSPICIOUS kind=suspicious_globals
        (picklescan logs no per-global line for merely suspicious globals)
    ``WARNING: ...`` / ``ERROR: ...`` / ``Invalid file ...`` log lines
                                                -> ERROR     kind=scan_error
    scan completed (summary present)            -> INFO      kind=scanned
    ``Scanned files: 0``                        -> INFO      kind=not_scanned (+ ERROR)
"""
from __future__ import annotations

import re
from pathlib import Path

from ..signals import Severity, Signal
from .external import ExternalScanner, RunResult, ScanFailure, tail

_FINDING = re.compile(
    r"^(?P<id>.+?): (?P<level>dangerous|suspicious) import '(?P<module>[^']*) (?P<name>[^']*)' FOUND"
)
_SUMMARY = {
    "scanned": re.compile(r"^Scanned files: (\d+)\s*$", re.M),
    "infected": re.compile(r"^Infected files: (\d+)\s*$", re.M),
    "suspicious": re.compile(r"^Suspicious globals: (\d+)\s*$", re.M),
    "dangerous": re.compile(r"^Dangerous globals: (\d+)\s*$", re.M),
}


class PickleScanScanner(ExternalScanner):
    name = "picklescan"
    dist = "picklescan"

    def build_command(self, target: Path, report: Path | None) -> list[str]:
        return [str(self.binary()), "-p", str(target)]

    def parse(self, run: RunResult, rel: str) -> list[Signal]:
        if run.exit_code not in (0, 1, 2):
            raise ScanFailure("unexpected_exit_code")
        text = run.stdout + "\n" + run.stderr
        counts: dict[str, int] = {}
        for key, rx in _SUMMARY.items():
            m = rx.search(text)
            if m is None:
                raise ScanFailure("unparsable_output", stdout_tail=tail(run.stdout))
            counts[key] = int(m.group(1))

        out: list[Signal] = []
        for line in text.splitlines():
            m = _FINDING.match(line)
            if m:
                sev = Severity.CRITICAL if m["level"] == "dangerous" else Severity.SUSPICIOUS
                kind = "dangerous_import" if sev is Severity.CRITICAL else "suspicious_import"
                ident = m["id"]
                member = ident.split(run.target + ":", 1)[1] if (run.target + ":") in ident else None
                ev = {"module": m["module"], "name": m["name"]}
                if member:
                    ev["member"] = member
                out.append(self.sig(rel, sev, kind, run, **ev))
            elif line.startswith(("WARNING:", "ERROR:")) or " Invalid file " in f" {line}":
                out.append(self.sig(rel, Severity.ERROR, "scan_error", run,
                                    reason="tool_warning", message=line[:500]))
        if run.exit_code == 2 and not any(s.severity is Severity.ERROR for s in out):
            out.append(self.sig(rel, Severity.ERROR, "scan_error", run, reason="tool_exit_2",
                                stderr_tail=tail(run.stderr)))
        if counts["suspicious"] and not any(s.kind == "suspicious_import" for s in out):
            out.append(self.sig(rel, Severity.SUSPICIOUS, "suspicious_globals", run,
                                count=counts["suspicious"]))
        if counts["dangerous"] and not any(s.kind == "dangerous_import" for s in out):
            out.append(self.sig(rel, Severity.CRITICAL, "dangerous_import", run, count=counts["dangerous"]))

        scanned = counts["scanned"] > 0
        if not scanned:
            out.append(self.sig(rel, Severity.ERROR, "scan_error", run, reason="no_files_scanned"))
        out.append(self.coverage(rel, run, scanned, **counts))
        return out
