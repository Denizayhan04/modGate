"""Every applicability entry must actually work: the real pinned tool completes on a
benign sample of that format (source references alone missed a broken one)."""
import gzip
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest
from conftest import make_pickle, make_torch_zip

from modgate.formats import detect
from modgate.static.applicability import load_table
from modgate.static.external import ExternalScanner
from modgate.static.normalize import normalized
from modgate.static.runner import _completed, default_analyzers

pytestmark = pytest.mark.scanner


def _npy(p: Path) -> Path:
    header = b"{'descr': '<f4', 'fortran_order': False, 'shape': (1,), }"
    header += b" " * (64 - (10 + len(header) + 1) % 64) + b"\n"
    p.write_bytes(b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header + b"\x00" * 4)
    return p


def _zip(p: Path) -> Path:
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("inner.dat", make_pickle(p.parent / "inner.pkl").read_bytes())  # no .pkl: stays "zip"
    return p


def _gguf(p: Path) -> Path:
    p.write_bytes(b"GGUF" + struct.pack("<IQQ", 3, 0, 0))
    return p


def _gzip(p: Path) -> Path:
    p.write_bytes(gzip.compress(make_pickle(p.parent / "inner.pkl").read_bytes(), mtime=0))
    return p


def _tar(p: Path) -> Path:
    inner = make_pickle(p.parent / "inner.pkl")
    with tarfile.open(p, "w") as tf:
        tf.add(inner, arcname="pickle")
    return p


SAMPLES = {"gzip": ("w.joblib", _gzip), "tar": ("w.pt", _tar),
           "pickle": ("w.pkl", make_pickle), "pytorch_zip": ("w.pt", make_torch_zip),
           "numpy": ("a.npy", _npy), "zip": ("a.zip", _zip), "gguf": ("m.gguf", _gguf)}
PAIRS = sorted((name, fmt) for name, formats in load_table().items() for fmt in formats)


@pytest.mark.parametrize("name,fmt", PAIRS)
def test_listed_tool_completes_on_benign_sample(name, fmt, tmp_path):
    scanner = next(a for a in default_analyzers() if a.name == name)
    if isinstance(scanner, ExternalScanner) and not scanner.binary().is_file():
        pytest.skip(f"{name} venv missing")
    filename, make = SAMPLES[fmt]
    path = make(tmp_path / filename)
    assert detect(path).format.value == fmt
    with normalized(path, fmt) as target:
        found = scanner.analyze(target, rel=filename, fmt=fmt)
    assert _completed(found), [(s.severity.value, s.kind, s.evidence) for s in found]
