"""Content-based model format detection.

Nothing here deserializes a model. We only read raw bytes (magic numbers,
the safetensors JSON header, a zip central directory) so that detection is
safe to run on untrusted files inside quarantine.

The result is a *routing hint* for the scanning stage, not a verdict.
"""
from __future__ import annotations

import codecs
import json
import pickletools
import re
import struct
import zipfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath


class Format(str, Enum):
    SAFETENSORS = "safetensors"
    PICKLE = "pickle"
    PYTORCH_ZIP = "pytorch_zip"
    KERAS_V3 = "keras_v3"
    HDF5 = "hdf5"
    GGUF = "gguf"
    NUMPY = "numpy"
    ONNX = "onnx"
    TF_SAVEDMODEL = "tf_savedmodel"
    PYTHON_SOURCE = "python_source"
    ZIP_OTHER = "zip"
    GZIP = "gzip"
    TAR = "tar"
    TEXT = "text"
    UNKNOWN = "unknown"


class Risk(str, Enum):
    LOW = "low"          # data-only format, no code on load
    MEDIUM = "medium"    # data format with known code/logic paths
    UNKNOWN = "unknown"  # could not identify -> treat as suspicious
    HIGH = "high"        # can execute arbitrary code when loaded


_RISK_ORDER = [Risk.LOW, Risk.MEDIUM, Risk.UNKNOWN, Risk.HIGH]


def max_risk(risks) -> Risk:
    result = Risk.LOW
    for r in risks:
        if _RISK_ORDER.index(r) > _RISK_ORDER.index(result):
            result = r
    return result


BASE_RISK = {
    Format.SAFETENSORS: Risk.LOW,
    Format.TEXT: Risk.LOW,
    Format.GGUF: Risk.MEDIUM,          # Jinja chat_template in metadata, parser bugs
    Format.NUMPY: Risk.MEDIUM,
    Format.HDF5: Risk.MEDIUM,          # Keras h5 may carry Lambda layers
    Format.ONNX: Risk.MEDIUM,          # custom ops, external data paths
    Format.TF_SAVEDMODEL: Risk.MEDIUM, # file I/O ops inside the graph
    Format.PICKLE: Risk.HIGH,
    Format.PYTORCH_ZIP: Risk.HIGH,     # zip around a pickle
    Format.KERAS_V3: Risk.HIGH,        # Lambda layers / safe_mode bypasses
    Format.PYTHON_SOURCE: Risk.HIGH,   # trust_remote_code
    Format.ZIP_OTHER: Risk.UNKNOWN,
    Format.GZIP: Risk.UNKNOWN,         # compressed: content not inspected (may hide a pickle)
    Format.TAR: Risk.UNKNOWN,          # archive, incl. legacy torch tar checkpoints
    Format.UNKNOWN: Risk.UNKNOWN,
}

PICKLE_EXTS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dill"}
TEXT_EXTS = {".json", ".txt", ".md", ".yaml", ".yml", ".jinja", ".csv"}
EXPECTED_BY_EXT = {
    ".safetensors": Format.SAFETENSORS,
    ".gguf": Format.GGUF,
    ".npy": Format.NUMPY,
    ".h5": Format.HDF5,
    ".hdf5": Format.HDF5,
    ".keras": Format.KERAS_V3,
}

SAFETENSORS_MAX_HEADER = 100 * 1024 * 1024
TEXT_SNIFF_BYTES = 64 * 1024
PICKLE_SNIFF_LIMIT = 64 * 1024 * 1024   # bytes the opcode parser may read from one "text" file
# Opcodes that can import, call or construct something while the stream is being loaded.
CODE_OPCODES = frozenset({"GLOBAL", "STACK_GLOBAL", "INST", "OBJ", "REDUCE", "BUILD", "NEWOBJ", "NEWOBJ_EX",
                          "EXT1", "EXT2", "EXT4", "PERSID", "BINPERSID"})


@dataclass(frozen=True)
class Detection:
    format: Format
    risk: Risk
    note: str | None = None


def _join(*notes: str | None) -> str | None:
    parts = [n for n in notes if n]
    return "; ".join(parts) if parts else None


def detect(path: Path) -> Detection:
    path = Path(path)
    size = path.stat().st_size
    with path.open("rb") as f:
        head = f.read(16)
    base = _detect_content(path, head, size)

    # Extension says one thing, content says another -> polyglot / disguise.
    expected = EXPECTED_BY_EXT.get(path.suffix.lower())
    if expected is not None and base.format is not expected:
        return Detection(
            base.format,
            max_risk([base.risk, Risk.MEDIUM]),
            _join(base.note, f"extension suggests {expected.value} but content is {base.format.value}"),
        )
    return base


def _detect_content(path: Path, head: bytes, size: int) -> Detection:
    name = path.name.lower()
    suffix = path.suffix.lower()

    if suffix == ".py":
        return Detection(Format.PYTHON_SOURCE, Risk.HIGH, "python source (trust_remote_code risk)")

    if head.startswith(b"GGUF"):
        return Detection(Format.GGUF, BASE_RISK[Format.GGUF])
    if head.startswith(b"\x93NUMPY"):
        return _numpy(path)
    if head.startswith(b"\x89HDF\r\n\x1a\n"):
        return Detection(Format.HDF5, BASE_RISK[Format.HDF5])
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return _zip(path)
    if head.startswith(b"\x1f\x8b"):
        return Detection(Format.GZIP, BASE_RISK[Format.GZIP], "gzip stream, content not inspected")

    st = _safetensors(path, head, size)
    if st is not None:
        return st

    if len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 5:
        return Detection(Format.PICKLE, Risk.HIGH, f"pickle protocol {head[1]}")
    if _is_tar(path):  # must precede the extension-based pickle assumption
        return Detection(Format.TAR, BASE_RISK[Format.TAR], "tar archive, content not inspected")
    if suffix in PICKLE_EXTS:
        # Protocol 0/1 pickles have no magic; be conservative.
        return Detection(Format.PICKLE, Risk.HIGH, "assumed pickle from extension")

    if suffix == ".onnx":
        return Detection(Format.ONNX, BASE_RISK[Format.ONNX])
    if name in {"saved_model.pb", "saved_model.pbtxt"}:
        return Detection(Format.TF_SAVEDMODEL, BASE_RISK[Format.TF_SAVEDMODEL])

    if suffix in TEXT_EXTS and _is_utf8(path):
        # Protocol 0/1 pickles have no magic number and are plain ASCII, so they pass for text.
        if looks_like_pickle(path):
            return Detection(Format.PICKLE, Risk.HIGH,
                             f"pickle opcode stream disguised with a text extension ({suffix})")
        return Detection(Format.TEXT, Risk.LOW)

    return Detection(Format.UNKNOWN, Risk.UNKNOWN)


class _PickleSniffLimit(Exception):
    pass


class _Limited:
    """File wrapper for pickletools.genops that stops reading after ``limit`` bytes."""

    def __init__(self, f, limit: int):
        self.f, self.left = f, limit

    def _take(self, data: bytes) -> bytes:
        self.left -= len(data)
        if self.left < 0:
            raise _PickleSniffLimit
        return data

    def read(self, n: int = -1) -> bytes:
        return self._take(self.f.read(n if n >= 0 else self.left + 1))

    def readline(self, n: int = -1) -> bytes:
        return self._take(self.f.readline(n if n >= 0 else self.left + 1))

    def seek(self, *a):
        return self.f.seek(*a)

    def tell(self) -> int:
        return self.f.tell()


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*")
_MARK_USERS = ("markobject",)


def looks_like_pickle(path: Path) -> bool:
    """True if the file starts like a pickle opcode stream (bytes are parsed, nothing is loaded).

    The stream is replayed on a model of the unpickler's stack (stack height, MARKs, memo, GLOBAL names that
    are valid identifiers), because ASCII text happens to spell valid opcodes ("hello" is BINGET, LIST, LIST,
    OBJ). It counts as a pickle when it reaches STOP in a consistent state with at least one opcode before it,
    or when a code-capable opcode (GLOBAL, REDUCE, BUILD, ...) ran with a consistent stack before the stream
    broke: Unpickler executes as it reads, so a payload followed by garbage or a missing STOP still fires.
    Reaching the read limit on a still-consistent stream counts as a pickle (fail closed). A lone STOP, JSON,
    prose and CSV are not pickles. Streams that only build data (no code-capable opcode) are still reported
    as pickles when complete, because the instruction is: a valid pickle stream is never "text".
    """
    height, marks, memo, ops, code_ok = 0, [], set(), 0, False
    try:
        with path.open("rb") as f:
            for op, arg, _pos in pickletools.genops(_Limited(f, PICKLE_SNIFF_LIMIT)):
                if op.name == "STOP":
                    return (ops > 0 and height >= 1) or code_ok
                before, after = op.stack_before, op.stack_after
                if op.name in ("GLOBAL", "INST"):
                    parts = str(arg).split(" ", 1)
                    if len(parts) != 2 or not all(_IDENT.fullmatch(x) for x in parts):
                        return code_ok          # find_class would fail: nothing runs
                if op.name in ("GET", "BINGET", "LONG_BINGET") and arg not in memo:
                    return code_ok              # KeyError in the unpickler
                if pickletools.markobject in before:
                    below = before.index(pickletools.markobject)
                    if not marks or marks[-1] < below:
                        return code_ok          # "could not find MARK"
                    height = marks.pop() - below + len(after)
                elif op.name == "MARK":
                    marks.append(height)
                elif op.name == "POP" and marks and marks[-1] == height:
                    marks.pop()                 # POP on top of a MARK removes the mark
                else:
                    if height < len(before):
                        return code_ok          # stack underflow
                    height += len(after) - len(before)
                if op.name in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo.add(arg)
                elif op.name == "MEMOIZE":
                    memo.add(len(memo))
                ops += 1
                code_ok = code_ok or op.name in CODE_OPCODES
        return code_ok
    except _PickleSniffLimit:
        return True
    except Exception:                           # unknown opcode, exhausted stream, bad argument, ...
        return code_ok


def _is_tar(path: Path) -> bool:
    with path.open("rb") as f:
        f.seek(257)
        return f.read(5) == b"ustar"


def _safetensors(path: Path, head: bytes, size: int) -> Detection | None:
    """Validate the safetensors layout: u64 LE header length, JSON header,
    data section whose length matches the declared tensor offsets."""
    if size < 10 or len(head) < 9:
        return None
    n = struct.unpack("<Q", head[:8])[0]
    if n == 0 or n > SAFETENSORS_MAX_HEADER or 8 + n > size or head[8:9] != b"{":
        return None

    with path.open("rb") as f:
        f.seek(8)
        raw = f.read(n)
    try:
        header = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return Detection(Format.SAFETENSORS, Risk.MEDIUM, "safetensors-like but header is not valid JSON")
    if not isinstance(header, dict):
        return Detection(Format.SAFETENSORS, Risk.MEDIUM, "safetensors header is not an object")

    data_len = size - 8 - n
    max_end = 0
    for key, value in header.items():
        if key == "__metadata__":
            continue
        offs = value.get("data_offsets") if isinstance(value, dict) else None
        if (
            not isinstance(offs, list) or len(offs) != 2
            or not all(isinstance(o, int) for o in offs)
            or not 0 <= offs[0] <= offs[1]
        ):
            return Detection(Format.SAFETENSORS, Risk.MEDIUM, f"invalid data_offsets for tensor {key!r}")
        max_end = max(max_end, offs[1])

    if max_end > data_len:
        return Detection(Format.SAFETENSORS, Risk.MEDIUM, "tensor offsets point past end of file (truncated?)")
    if max_end < data_len:
        return Detection(
            Format.SAFETENSORS, Risk.MEDIUM,
            f"{data_len - max_end} trailing bytes after tensor data (hidden payload?)",
        )
    return Detection(Format.SAFETENSORS, Risk.LOW, f"{len(header) - ('__metadata__' in header)} tensors")


def _numpy(path: Path) -> Detection:
    with path.open("rb") as f:
        f.seek(6)
        major = f.read(1)
        f.read(1)
        hlen = struct.unpack("<H", f.read(2))[0] if major == b"\x01" else struct.unpack("<I", f.read(4))[0]
        header = f.read(min(hlen, 64 * 1024))
    if b"|O" in header or b"'O'" in header:
        return Detection(Format.NUMPY, Risk.HIGH, "object dtype (contains pickle)")
    return Detection(Format.NUMPY, BASE_RISK[Format.NUMPY])


def _zip(path: Path) -> Detection:
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()  # central directory only, nothing extracted
    except zipfile.BadZipFile:
        return Detection(Format.UNKNOWN, Risk.UNKNOWN, "zip magic but unreadable archive")

    unsafe = any(n.startswith("/") or ".." in PurePosixPath(n).parts for n in names)
    note = "zip has entries with unsafe paths" if unsafe else None

    if any(n.endswith(".pkl") for n in names):
        return Detection(Format.PYTORCH_ZIP, Risk.HIGH, _join("contains pickle", note))
    if "config.json" in names and any(n.endswith(".weights.h5") for n in names):
        return Detection(Format.KERAS_V3, Risk.HIGH, note)
    if path.suffix.lower() == ".npz":
        return Detection(Format.NUMPY, Risk.MEDIUM, _join("npz archive", note))
    return Detection(Format.ZIP_OTHER, Risk.UNKNOWN, note)


def _is_utf8(path: Path) -> bool:
    with path.open("rb") as f:
        chunk = f.read(TEXT_SNIFF_BYTES)
    try:
        codecs.getincrementaldecoder("utf-8")().decode(chunk, final=False)
    except UnicodeDecodeError:
        return False
    return b"\x00" not in chunk
