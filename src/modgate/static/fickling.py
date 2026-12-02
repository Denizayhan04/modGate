"""fickling wrapper (trailofbits/fickling, run from its own venv).

Command: ``fickling --check-safety --json-output <report.json> <pickle>``. fickling
analyses the opcode stream symbolically and never runs the pickle. The minimal install
cannot read ``torch`` zips, so for ``pytorch_zip`` the ``*.pkl`` members are copied out of
the zip (central directory + member bytes only, no deserialization) and scanned one by one.

Exit codes (verified in ``fickling/constants.py`` of fickling 0.1.13 and the ``return``
statements in ``fickling/cli.py``):
    0  EXIT_CLEAN   - nothing unsafe found (does NOT prove safety)
    1  EXIT_UNSAFE  - severity above LIKELY_SAFE ("found issues")
    2  EXIT_ERROR   - parse failure or other error
Anything else -> ERROR. fickling itself says a parse failure "might be indicative of a
maliciously crafted pickle", so exit 2 is an ERROR signal, never a clean result.

Severity mapping (``fickling.analysis.Severity`` -> signal):
    LIKELY_SAFE                                   -> (no finding; INFO scanned)
    POSSIBLY_UNSAFE, SUSPICIOUS                   -> SUSPICIOUS kind=fickling_finding
    LIKELY_UNSAFE, LIKELY_OVERTLY_MALICIOUS,
    OVERTLY_MALICIOUS                             -> CRITICAL   kind=fickling_finding
    exit 2 / missing or unparsable report         -> ERROR      kind=scan_error
    each analysed pickle                          -> INFO       kind=scanned
"""
from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path

from ..signals import Severity, Signal
from .external import ExternalScanner, RunResult, ScanFailure, Target, tail

MAX_MEMBER_BYTES = 2 * 1024**3

_SEVERITY = {
    "LIKELY_SAFE": None,
    "POSSIBLY_UNSAFE": Severity.SUSPICIOUS,
    "SUSPICIOUS": Severity.SUSPICIOUS,
    "LIKELY_UNSAFE": Severity.CRITICAL,
    "LIKELY_OVERTLY_MALICIOUS": Severity.CRITICAL,
    "OVERTLY_MALICIOUS": Severity.CRITICAL,
}


class FicklingScanner(ExternalScanner):
    name = "fickling"
    dist = "fickling"
    uses_report_file = True

    def build_command(self, target: Path, report: Path | None) -> list[str]:
        assert report is not None
        return [str(self.binary()), "--check-safety", "--json-output", str(report), str(target)]

    def prepare(self, path: Path, workdir: Path, fmt: str | None) -> list[Target]:
        if fmt not in ("pytorch_zip", "zip"):
            return super().prepare(path, workdir, fmt)
        targets: list[Target] = []
        try:
            with zipfile.ZipFile(path) as zf:
                members = [i for i in zf.infolist() if not i.is_dir() and i.filename.endswith(".pkl")]
                for n, info in enumerate(members):
                    if info.file_size > MAX_MEMBER_BYTES:
                        raise ScanFailure("zip_member_too_large", member=info.filename, size=info.file_size)
                    dst = workdir / f"member-{n}.pkl"
                    with zf.open(info) as src, open(dst, "wb") as out:
                        shutil.copyfileobj(src, out)
                    targets.append(Target(dst, info.filename))
        except (zipfile.BadZipFile, OSError) as e:
            raise ScanFailure("bad_zip", detail=str(e)) from e
        if not targets:
            raise ScanFailure("no_pickle_members")
        return targets

    def parse(self, run: RunResult, rel: str) -> list[Signal]:
        if run.exit_code not in (0, 1, 2):
            raise ScanFailure("unexpected_exit_code")
        if run.exit_code == 2:
            raise ScanFailure("fickling_error", note="parse failure may indicate a crafted pickle")
        if not run.report:
            raise ScanFailure("missing_report")
        try:
            data = json.loads(run.report)
            name = str(data["severity"])
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            raise ScanFailure("unparsable_report", detail=str(e), report_tail=tail(run.report)) from e
        if name not in _SEVERITY:
            raise ScanFailure("unknown_severity", severity=name)
        sev = _SEVERITY[name]
        out: list[Signal] = []
        if sev is not None:
            out.append(self.sig(rel, sev, "fickling_finding", run, severity=name,
                                analysis=str(data.get("analysis", ""))[:2000],
                                results=data.get("detailed_results", {})))
        elif run.exit_code == 1:  # exit says unsafe but report says safe: inconsistent
            raise ScanFailure("inconsistent_result", severity=name)
        out.append(self.coverage(rel, run, True, severity=name))
        return out
