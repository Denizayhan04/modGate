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
    opcode fickling does not implement            -> INFO       kind=unsupported + not_scanned

Unsupported opcodes (a gap in fickling 0.1.13, paths relative to its installed package):
``fickling/fickle.py:544`` raises ``NotImplementedError("TODO: Add support for Opcode <name>")``
for any opcode without an implementing class (e.g. ``BYTEARRAY8``, protocol 5), and
``fickling/fickle.py:548`` the "Pickle opcode" variant for a class without ``run()``.
The file does not count as covered by fickling: the runner's coverage rule still needs
another analyzer to complete, otherwise ``ERROR no_coverage``.
"""
from __future__ import annotations

import json
import pickletools
import re
import shutil
import zipfile
from pathlib import Path

from ..signals import Severity, Signal
from .external import ExternalScanner, RunResult, ScanFailure, Target, tail

MAX_MEMBER_BYTES = 2 * 1024**3

# Only the exception line that ends the traceback counts, and only for a real opcode name.
_UNSUPPORTED = re.compile(r"NotImplementedError: TODO: Add support for (?:Pickle )?[Oo]pcode (\w+)")
_OPCODE_NAMES = frozenset(op.name for op in pickletools.opcodes)

_SEVERITY = {
    "LIKELY_SAFE": None,
    "POSSIBLY_UNSAFE": Severity.SUSPICIOUS,
    "SUSPICIOUS": Severity.SUSPICIOUS,
    "LIKELY_UNSAFE": Severity.CRITICAL,
    "LIKELY_OVERTLY_MALICIOUS": Severity.CRITICAL,
    "OVERTLY_MALICIOUS": Severity.CRITICAL,
}

_RANK = {None: 0, Severity.SUSPICIOUS: 1, Severity.CRITICAL: 2}


def _json_values(text: str) -> list[dict]:
    """All JSON objects of ``text``, which may hold several back to back (one per pickle of the stream)."""
    dec, i, out = json.JSONDecoder(), 0, []
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return out
        obj, i = dec.raw_decode(text, i)
        if not isinstance(obj, dict):
            raise TypeError("report is not an object")
        out.append(obj)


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
        lines = run.stderr.strip().splitlines()
        m = _UNSUPPORTED.fullmatch(lines[-1].strip()) if lines and not run.report else None
        if m and m[1] in _OPCODE_NAMES and run.exit_code in (1, 2):
            return [self.sig(rel, Severity.INFO, "unsupported", run, opcode=m[1], exit_code=run.exit_code),
                    self.coverage(rel, run, False)]
        if run.exit_code not in (0, 1, 2):
            raise ScanFailure("unexpected_exit_code")
        if run.exit_code == 2:
            raise ScanFailure("fickling_error", note="parse failure may indicate a crafted pickle")
        if not run.report:
            raise ScanFailure("missing_report")
        try:
            datas = _json_values(run.report)
            names = [str(d["severity"]) for d in datas]
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            raise ScanFailure("unparsable_report", detail=str(e), report_tail=tail(run.report)) from e
        if not datas:
            raise ScanFailure("missing_report")
        unknown = [n for n in names if n not in _SEVERITY]
        if unknown:
            raise ScanFailure("unknown_severity", severity=unknown[0])
        # fickling writes one report per pickle of a multi-pickle stream (legacy torch.save); the worst one decides
        worst = max(range(len(names)), key=lambda i: _RANK[_SEVERITY[names[i]]])
        data, name = datas[worst], names[worst]
        sev = _SEVERITY[name]
        out: list[Signal] = []
        if sev is not None:
            out.append(self.sig(rel, sev, "fickling_finding", run, severity=name,
                                analysis=str(data.get("analysis", ""))[:2000],
                                results=data.get("detailed_results", {})))
        elif run.exit_code == 1:  # exit says unsafe but report says safe: inconsistent
            raise ScanFailure("inconsistent_result", severity=name)
        out.append(self.coverage(rel, run, True, severity=name, pickles=len(datas)))
        return out
