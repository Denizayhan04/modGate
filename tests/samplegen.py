"""Synthetic canary sample generators (harmless payloads only, see test-samples skill).

Pickles are written as raw opcodes; generating a pickle never loads one.
"""
from __future__ import annotations

import zipfile
from pathlib import Path

# Protocol-0 pickle: GLOBAL os.system, call with one string argument.
CANARY_OS_SYSTEM = b"cos\nsystem\n(S'echo MODGATE_CANARY'\ntR."
# Same canary with a PROTO 2 header, so formats.py recognises it as a pickle by content.
CANARY_OS_SYSTEM_P2 = b"\x80\x02" + CANARY_OS_SYSTEM
# Protocol-0 pickle: builtins.print("MODGATE_CANARY")
CANARY_PRINT = b"cbuiltins\nprint\n(S'MODGATE_CANARY'\ntR."


def write_canary_pickle(path: Path, payload: bytes = CANARY_OS_SYSTEM) -> Path:
    """Write an inert canary pickle (looks dangerous to scanners, does nothing harmful)."""
    path.write_bytes(payload)
    return path


def write_canary_torch_zip(path: Path, payload: bytes = CANARY_OS_SYSTEM) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("archive/data.pkl", payload)
        zf.writestr("archive/version", "3\n")
    return path
