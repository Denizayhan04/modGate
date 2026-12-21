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


# Legacy ``torch.save`` (pre-1.6) streams start with a pickled magic number and then hold several pickles followed by
# raw storage bytes; scanners only handle that layout under a torch-style name, a ``.pkl`` name makes picklescan stop
# at the first non-pickle byte.
LEGACY_TORCH_MAGIC = bytes.fromhex("80028a0a6cfc9c46f9206aa850")  # PROTO 2, LONG1 0x1950a86a20f9469cfc6c, ...
LEGACY_TORCH_SUFFIX = ".bin"


def is_legacy_torch(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(len(LEGACY_TORCH_MAGIC)) == LEGACY_TORCH_MAGIC
    except OSError:
        return False


def normalized_name(name: str, fmt: str | None, legacy_torch: bool = False) -> str:
    suffix = CANONICAL_SUFFIX.get(fmt or "")
    if legacy_torch and fmt == Format.PICKLE.value:
        suffix = LEGACY_TORCH_SUFFIX
        if Path(name).suffix.lower() in (".bin", ".pt", ".pth"):
            return Path(name).name
    p = Path(name)
    if suffix is None or p.suffix.lower() == suffix:
        return p.name
    return p.stem + suffix


@contextmanager
def normalized(path: Path, fmt: str | None, enabled: bool = True, workdir: Path | None = None) -> Iterator[Path]:
    """Yield ``path`` itself, or a temporary link/copy carrying the canonical suffix.

    ``workdir`` should be on the same filesystem as ``path`` (the store's staging directory): the system temp
    directory is often a small tmpfs, where the link is impossible and a copy of a large model does not fit."""
    name = normalized_name(path.name, fmt, is_legacy_torch(path)) if enabled else path.name
    if name == path.name:
        yield path
        return
    with tempfile.TemporaryDirectory(prefix="modgate-norm-", dir=workdir) as td:
        dst = Path(td) / name
        try:
            os.link(path, dst)
        except OSError:  # e.g. temp dir on another filesystem
            shutil.copyfile(path, dst)
        yield dst
