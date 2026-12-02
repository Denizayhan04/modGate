"""Give external scanners a file name that matches the content-detected format.

Some scanners (modelscan) dispatch on the file extension, so a pickle named
``model.safetensors`` would be skipped. The runner therefore exposes such a file
under the canonical extension of the format ``formats.py`` detected, as a temporary
hardlink (a copy if hardlinking is impossible). Only the name changes; nothing is
read as a model. Formats without a canonical extension (``unknown`` ...) keep their
original name. Disabled with ``modgate scan --no-normalize`` ("vanilla" tool runs).
"""
from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ..formats import Format

CANONICAL_SUFFIX = {
    Format.PICKLE.value: ".pkl",
    Format.PYTORCH_ZIP.value: ".pt",
    Format.NUMPY.value: ".npy",
    Format.KERAS_V3.value: ".keras",
    Format.HDF5.value: ".h5",
    Format.GGUF.value: ".gguf",
    Format.ONNX.value: ".onnx",
    Format.PYTHON_SOURCE.value: ".py",
    Format.ZIP_OTHER.value: ".zip",
}


def normalized_name(name: str, fmt: str | None) -> str:
    suffix = CANONICAL_SUFFIX.get(fmt or "")
    p = Path(name)
    if suffix is None or p.suffix.lower() == suffix:
        return p.name
    return p.stem + suffix


@contextmanager
def normalized(path: Path, fmt: str | None, enabled: bool = True) -> Iterator[Path]:
    """Yield ``path`` itself, or a temporary link/copy carrying the canonical suffix."""
    name = normalized_name(path.name, fmt) if enabled else path.name
    if name == path.name:
        yield path
        return
    with tempfile.TemporaryDirectory(prefix="modgate-norm-") as td:
        dst = Path(td) / name
        try:
            os.link(path, dst)
        except OSError:  # e.g. temp dir on another filesystem
            shutil.copyfile(path, dst)
        yield dst
