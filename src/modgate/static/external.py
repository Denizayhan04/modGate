"""Shared machinery for wrapping external scanners (subprocess, fail-closed).

Each scanner lives in its own virtualenv (``tools/venvs/<name>/``, see
``tools/setup_scanners.sh``) and is never imported into this process. Calls use
``subprocess.run`` with an argument list (no shell), a timeout, a scrubbed
environment and a private temporary working directory/HOME.

The scanned file is exposed to the tool through a symlink inside that temporary
directory under the *same name* it was given. Choosing a name that matches the detected
format is the runner's job (see ``normalize.py``), so wrappers stay "vanilla".
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from ..signals import Severity, Signal

DEFAULT_TIMEOUT_S = 300
STDERR_TAIL = 2048

def tools_root() -> Path:
    env = os.environ.get("MODGATE_TOOLS_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[3] / "tools"


def tail(text: str, n: int = STDERR_TAIL) -> str:
    return text[-n:] if len(text) > n else text


class ScanFailure(Exception):
    """Raised by a parser when the tool output cannot be trusted as a result."""

    def __init__(self, reason: str, **evidence):
        super().__init__(reason)
        self.reason = reason
        self.evidence = evidence


@dataclass
class Target:
    path: Path
    label: str | None = None   # e.g. zip member name when the file was unpacked


@dataclass
class RawOutcome:
    """What a plain invocation of the tool did: only the exit code and timing, nothing is interpreted."""
    status: str                # "ok" | "timeout" | "not_installed" | "spawn_failed"
    exit_code: int | None
    duration_ms: int


@dataclass
class RunResult:
    exit_code: int
    stdout: str
    stderr: str
    report: str | None         # content of the tool's report file, if it writes one
    target: str                # file name given to the tool
    duration_ms: int = 0
    label: str | None = None


class ExternalScanner:
    """Base class; subclasses define ``name``, ``dist``, ``build_command`` and ``parse``."""

    name: str = ""
    dist: str = ""              # PyPI distribution name, used to read the pinned version
    uses_report_file: bool = False

    def __init__(self, venv_root: Path | None = None, timeout: float = DEFAULT_TIMEOUT_S):
        self.venv = (Path(venv_root) if venv_root else tools_root() / "venvs") / self.name
        self.timeout = timeout
        self._version: str | None = None

    # --- version ------------------------------------------------------------

    def python(self) -> Path:
        return self.venv / "bin" / "python"

    def binary(self) -> Path:
        return self.venv / "bin" / self.name

    def version(self) -> str:
        if self._version is None:
            self._version = self._discover_version()
        return self._version

    def _discover_version(self) -> str:
        try:
            r = subprocess.run(
                [str(self.python()), "-I", "-c",
                 f"import importlib.metadata as m; print(m.version({self.dist!r}))"],
                capture_output=True, text=True, timeout=30, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return "unknown"
        out = r.stdout.strip()
        return out if r.returncode == 0 and re.fullmatch(r"[0-9A-Za-z.+!_-]+", out) else "unknown"

    @property
    def source(self) -> str:
        return f"{self.name}@{self.version()}"

    # --- hooks for subclasses -----------------------------------------------

    def build_command(self, target: Path, report: Path | None) -> list[str]:
        raise NotImplementedError

    def parse(self, run: RunResult, rel: str) -> list[Signal]:
        raise NotImplementedError

    def prepare(self, path: Path, workdir: Path, fmt: str | None) -> list[Target]:
        """Expose ``path`` to the tool; default: one symlink with the same file name."""
        inner = workdir / "input"  # own directory: the name cannot collide with reports/HOME
        inner.mkdir()
        link = inner / path.name
        link.symlink_to(path.resolve())
        return [Target(link)]

    def env(self, home: Path) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "PYTHONIOENCODING": "utf-8",
            # modelaudit ships opt-out telemetry; the pipeline must never phone home.
            "PROMPTFOO_DISABLE_TELEMETRY": "1",
            "NO_ANALYTICS": "1",
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
            "NO_COLOR": "1",
            "TERM": "dumb",
        }

    # --- driver ---------------------------------------------------------------

    def error(self, rel: str, reason: str, **evidence) -> Signal:
        return Signal(self.source, Severity.ERROR, rel, "scan_error", {"reason": reason, **evidence})

    def analyze(self, path: Path, *, rel: str | None = None, fmt: str | None = None) -> list[Signal]:
        rel = rel or Path(path).name
        t0 = time.monotonic()
        try:
            signals = self._analyze(Path(path), rel, fmt)
        except Exception as e:  # fail-closed: nothing is swallowed as "clean"
            signals = [self.error(rel, "unexpected_exception", exception=f"{type(e).__name__}: {e}")]
        ms = int((time.monotonic() - t0) * 1000)
        for s in signals:
            if s.kind in {"scanned", "not_scanned", "scan_error"}:
                s.evidence.setdefault("duration_ms", ms)
        return signals

    def _analyze(self, path: Path, rel: str, fmt: str | None) -> list[Signal]:
        if not self.binary().is_file():
            return [self.error(rel, "scanner_not_installed", venv=str(self.venv))]
        out: list[Signal] = []
        with tempfile.TemporaryDirectory(prefix=f"modgate-{self.name}-") as td:
            work = Path(td)
            home = work / "home"
            home.mkdir()
            try:
                targets = self.prepare(path, work, fmt)
            except ScanFailure as e:
                return [self.error(rel, e.reason, **e.evidence)]
            if not targets:
                return [self.error(rel, "nothing_to_scan")]
            for i, tgt in enumerate(targets):
                out.extend(self._run_one(tgt, rel, work, home, i))
        return out

    def _run_one(self, tgt: Target, rel: str, work: Path, home: Path, idx: int) -> list[Signal]:
        report = work / f"report-{idx}.json" if self.uses_report_file else None
        cmd = self.build_command(tgt.path, report)
        t0 = time.monotonic()
        extra = {"member": tgt.label} if tgt.label else {}
        try:
            r = subprocess.run(
                cmd, capture_output=True, timeout=self.timeout, check=False,
                cwd=work, env=self.env(home), stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired as e:
            err = (e.stderr or b"").decode("utf-8", "replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
            return [self.error(rel, "timeout", timeout_s=self.timeout, stderr_tail=tail(err), **extra)]
        except OSError as e:
            return [self.error(rel, "spawn_failed", exception=str(e), **extra)]
        run = RunResult(
            exit_code=r.returncode,
            stdout=r.stdout.decode("utf-8", "replace"),
            stderr=r.stderr.decode("utf-8", "replace"),
            report=None,
            target=tgt.path.name,
            duration_ms=int((time.monotonic() - t0) * 1000),
            label=tgt.label,
        )
        if report is not None and report.is_file():
            run.report = report.read_text(encoding="utf-8", errors="replace")
        try:
            return self.parse(run, rel)
        except ScanFailure as e:
            return [self.error(rel, e.reason, exit_code=run.exit_code,
                               stderr_tail=tail(run.stderr), **extra, **e.evidence)]
        except Exception as e:
            return [self.error(rel, "parse_exception", exit_code=run.exit_code,
                               exception=f"{type(e).__name__}: {e}",
                               stderr_tail=tail(run.stderr), **extra)]

    # --- vanilla invocation (benchmark baseline) -------------------------------

    def raw_run(self, path: Path) -> RawOutcome:
        """Run the tool exactly as a user would: original file name, the tool's own command line, no wrapper
        interpretation of its output. Used by ``modgate bench`` for the "vanilla scanner" rows; the wrapper's
        ``prepare`` hook (zip unpacking, ...) is deliberately not used."""
        t0 = time.monotonic()
        if not self.binary().is_file():
            return RawOutcome("not_installed", None, 0)
        with tempfile.TemporaryDirectory(prefix=f"modgate-{self.name}-raw-") as td:
            work = Path(td)
            home = work / "home"
            home.mkdir()
            (tgt,) = ExternalScanner.prepare(self, path, work, None)
            report = work / "report-raw.json" if self.uses_report_file else None
            try:
                r = subprocess.run(self.build_command(tgt.path, report), capture_output=True, timeout=self.timeout,
                                   check=False, cwd=work, env=self.env(home), stdin=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                return RawOutcome("timeout", None, int((time.monotonic() - t0) * 1000))
            except OSError:
                return RawOutcome("spawn_failed", None, int((time.monotonic() - t0) * 1000))
        return RawOutcome("ok", r.returncode, int((time.monotonic() - t0) * 1000))

    # --- helpers for parsers --------------------------------------------------

    def sig(self, rel: str, severity: Severity, kind: str, run: RunResult, /, **evidence) -> Signal:
        if run.label:
            evidence.setdefault("member", run.label)
        return Signal(self.source, severity, rel, kind, evidence)

    def coverage(self, rel: str, run: RunResult, scanned: bool, /, **evidence) -> Signal:
        kind = "scanned" if scanned else "not_scanned"
        return self.sig(rel, Severity.INFO, kind, run, duration_ms=run.duration_ms, **evidence)
