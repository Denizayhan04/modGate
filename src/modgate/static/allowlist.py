"""Known-good globals, loaded from ``allowlists/*.json`` (stdlib-only).

Each file lists ``exact`` names (``module.name``) and ``prefixes`` (a module or class
family, ``torch.nn.``) and every entry maps to the non-empty string naming its source.
A name that is on the deny list is never allowed, whatever the lists say.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .denylist import is_denied_path

DIR = Path(__file__).with_name("allowlists")


class AllowlistError(ValueError):
    """An allowlist file is malformed or an entry has no source."""


@dataclass(frozen=True)
class AllowList:
    exact: frozenset[str]
    prefixes: tuple[str, ...]
    sha256: str                      # over the concatenated file contents, for result files

    def allows(self, full: str) -> bool:
        if is_denied_path(full):
            return False
        return full in self.exact or any(full.startswith(p) for p in self.prefixes)


def load(directory: Path = DIR) -> AllowList:
    exact: set[str] = set()
    prefixes: set[str] = set()
    digest = hashlib.sha256()
    files = sorted(directory.glob("*.json"))
    if not files:
        raise AllowlistError(f"no allowlist files in {directory}")
    for path in files:
        raw = path.read_bytes()
        digest.update(raw)
        data = json.loads(raw)
        for key, bucket in (("exact", exact), ("prefixes", prefixes)):
            for entry, source in data.get(key, {}).items():
                if not isinstance(source, str) or not source.strip():
                    raise AllowlistError(f"{path.name}: entry {entry!r} has no source")
                if key == "prefixes" and not entry.endswith("."):
                    raise AllowlistError(f"{path.name}: prefix {entry!r} must end with '.'")
                bucket.add(entry)
    return AllowList(frozenset(exact), tuple(sorted(prefixes)), digest.hexdigest())
