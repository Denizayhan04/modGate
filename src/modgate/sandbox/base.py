"""Sandbox backend interface (stdlib-only). The host side never loads a model."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

MODES = ("convert", "observe")
DEFAULT_MEMORY_MB = 2048
MAX_MEMORY_MB = 12288          # the root wrapper enforces the same cap
MIN_MEMORY_MB = 64


class SandboxError(Exception):
    """The sandbox could not run the job (infrastructure failure: fail closed, never 'clean')."""


@dataclass(frozen=True)
class Job:
    file: Path                # the quarantined file (read only by the sandbox, copied after a hash check)
    sha256: str
    mode: str
    timeout_s: int = 300
    memory_mb: int = DEFAULT_MEMORY_MB

    def __post_init__(self) -> None:
        if not MIN_MEMORY_MB <= self.memory_mb <= MAX_MEMORY_MB:
            raise ValueError(f"memory_mb must be {MIN_MEMORY_MB}..{MAX_MEMORY_MB}, got {self.memory_mb}")


@dataclass
class Result:
    wrapper: dict                         # result.json written by the root wrapper
    report: dict | None                   # report.json written by the guest (None: guest wrote nothing)
    strace: str                           # gVisor --strace log ("" when there is none)
    out_dir: Path
    converted: Path | None = None         # model.safetensors when the guest produced one
    extra: dict = field(default_factory=dict)

    @property
    def runsc(self) -> dict:
        return self.wrapper.get("runsc") or {}


class SandboxBackend(ABC):
    name = "abstract"

    @abstractmethod
    def run(self, job: Job, out_dir: Path) -> Result:
        """Run one file; ``out_dir`` is a fresh private directory for the outputs."""

    def describe(self) -> dict:
        return {"backend": self.name}


class FakeBackend(SandboxBackend):
    """Test double: returns a canned Result per file name (never touches the file)."""

    name = "fake"

    def __init__(self, results: dict[str, Result | Exception] | None = None, default: Result | None = None):
        self.results = results or {}
        self.default = default
        self.jobs: list[Job] = []

    def run(self, job: Job, out_dir: Path) -> Result:
        self.jobs.append(job)
        r = self.results.get(job.file.name, self.default)
        if r is None:
            raise SandboxError(f"no canned result for {job.file.name}")
        if isinstance(r, Exception):
            raise r
        r.out_dir = out_dir
        return r
