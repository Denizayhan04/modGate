"""gVisor backend: calls the root-owned wrapper through sudo (no ModGate code ever runs as root).

The wrapper (tools/sandbox/modgate-sandbox-run, installed by tools/setup_sandbox.sh) verifies the
SHA-256, builds the OCI spec itself and returns fixed output files. This class only translates
its exit codes and files into a ``Result`` or a ``SandboxError``.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .base import DEFAULT_MEMORY_MB, Job, Result, SandboxBackend, SandboxError

WRAPPER = "/usr/local/sbin/modgate-sandbox-run"
SUDO = "/usr/bin/sudo"
MAX_STRACE = 256 << 20


class GVisorBackend(SandboxBackend):
    name = "gvisor"

    def __init__(self, wrapper: str = WRAPPER, sudo: str = SUDO):
        self.wrapper, self.sudo = wrapper, sudo

    def run(self, job: Job, out_dir: Path) -> Result:
        argv = [self.sudo, "-n", self.wrapper, job.mode, "--file", str(job.file), "--sha256", job.sha256,
                "--out-dir", str(out_dir), "--timeout", str(job.timeout_s)]
        if job.memory_mb != DEFAULT_MEMORY_MB:      # an installed wrapper that predates the flag keeps working
            argv += ["--memory-mb", str(job.memory_mb)]
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=job.timeout_s + 120,
                               env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, check=False)
        except (OSError, subprocess.SubprocessError) as e:
            raise SandboxError(f"wrapper could not be run: {type(e).__name__}: {e}") from e
        if p.returncode != 0:
            raise SandboxError(f"wrapper exit {p.returncode}: {p.stderr.strip()[-500:]}")
        try:
            wrapper = json.loads((out_dir / "result.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise SandboxError(f"wrapper result unreadable: {type(e).__name__}: {e}") from e
        report = None
        if (out_dir / "report.json").is_file():
            try:
                report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                report = None                  # unreadable guest output is the same as no report
            if not isinstance(report, dict):
                report = None
        log = out_dir / "strace.log"
        strace = log.read_text(encoding="utf-8", errors="replace") if log.is_file() else ""
        converted = out_dir / "model.safetensors"
        return Result(wrapper, report, strace, out_dir, converted if converted.is_file() else None)

    def describe(self) -> dict:
        return {"backend": self.name, "wrapper": self.wrapper}
