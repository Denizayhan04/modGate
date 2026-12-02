"""Analyzer protocol for the static stage."""
from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from ..signals import Signal


@runtime_checkable
class StaticAnalyzer(Protocol):
    name: str

    def version(self) -> str:
        """Pinned tool version (``"unknown"`` if it cannot be determined)."""

    def analyze(self, path: Path, *, rel: str | None = None, fmt: str | None = None) -> list[Signal]:
        """Analyze one file; never raise, never return "clean" on failure.

        ``rel`` is the intake-relative POSIX path used in ``Signal.file`` (defaults to
        the file name); ``fmt`` is the content-detected ``formats.Format`` value.
        """
