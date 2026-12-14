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


# --- opcode-analyzer samples (raw bytes; nothing here is ever loaded) -----------------------

import base64  # noqa: E402
import gzip  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import pickle  # noqa: E402
import tarfile  # noqa: E402

STOP = b"."


def proto(n: int) -> bytes:
    return b"\x80" + bytes([n])


def global_call(module: str, name: str, arg: str = "echo MODGATE_CANARY", protocol: int = 0) -> bytes:
    """GLOBAL module name; call it with one string (protocol 0 text opcodes, or PROTO 2 binary)."""
    head = proto(2) if protocol >= 2 else b""
    return head + f"c{module}\n{name}\n(S'{arg}'\ntR.".encode()


def stack_global_call(module: str, name: str, arg: str = "echo MODGATE_CANARY") -> bytes:
    """Protocol 4: SHORT_BINUNICODE x2, STACK_GLOBAL, call with one string."""
    def s(x: str) -> bytes:
        return b"\x8c" + bytes([len(x)]) + x.encode() + b"\x94"
    return (proto(4) + s(module) + s(name) + b"\x93" + s(arg) + b"\x85\x94R\x94" + STOP)


def getattr_call(target_module: str, target_name: str, attr: str, arg: str = "echo MODGATE_CANARY") -> bytes:
    """getattr(module.name, attr)(arg), protocol 2 names (``__builtin__``)."""
    return proto(2) + (f"c__builtin__\ngetattr\n(c{target_module}\n{target_name}\nS'{attr}'\ntR"
                       f"(S'{arg}'\ntR.").encode()


def getattr_of_call_result() -> bytes:
    """getattr(<result of a call>, 'x'): the target is not a global, so it cannot be resolved."""
    return (proto(2) + b"c__builtin__\ngetattr\n(cbuiltins\nobject\n)RS'x'\ntR.")


def partial_call(module: str, name: str, *args: str) -> bytes:
    """functools.partial(module.name, *args): builds the wrapper object, calls nothing."""
    bound = "".join(f"S'{a}'\n" for a in args)
    return proto(2) + f"cfunctools\npartial\n(c{module}\n{name}\n{bound}tR.".encode()


def partial_of_getattr(module: str, name: str, attr: str) -> bytes:
    """partial(getattr, module.name, attr)"""
    return (proto(2) + f"cfunctools\npartial\n(c__builtin__\ngetattr\nc{module}\n{name}\nS'{attr}'\ntR."
            .encode())


def partial_getattr_then_call(module: str, name: str, attr: str) -> bytes:
    """partial(getattr, module.name)(attr): the name arrives only at the second call."""
    return (proto(2) + f"cfunctools\npartial\n(c__builtin__\ngetattr\nc{module}\n{name}\ntR(S'{attr}'\ntR."
            .encode())


def partial_of_call_result() -> bytes:
    """partial(<result of a call>): the wrapped callable cannot be resolved."""
    return proto(2) + b"cfunctools\npartial\n(cbuiltins\nobject\n)RtR."


def partial_with_state(module: str, name: str, new_module: str, new_name: str) -> bytes:
    """partial(module.name), then BUILD replaces the wrapped callable (as partial.__setstate__ does)."""
    return (proto(2) + f"cfunctools\npartial\n(c{module}\n{name}\ntR"
            f"(c{new_module}\n{new_name}\n)NNtb.".encode())


def bytearray_pickle() -> bytes:
    """Protocol 5 with BYTEARRAY8, which fickling 0.1.13 does not implement."""
    return pickle.dumps({"w": bytearray(b"MODGATE_CANARY")}, protocol=5)


def pickle_of_bytes(payload: bytes, protocol: int = 4) -> bytes:
    return pickle.dumps(payload, protocol=protocol)       # dumping is not loading


def benign_pickle(protocol: int) -> bytes:
    return pickle.dumps({"weights": [1, 2, 3], "name": "demo", "n": 3.5}, protocol=protocol)


def legacy_torch_stream() -> bytes:
    """Legacy torch layout: five pickles (magic, protocol, sys_info, object, keys) + raw data."""
    magic = pickle.dumps(0x1950A86A20F9469CFC6C, protocol=2)
    parts = [magic, pickle.dumps(1001, protocol=2), pickle.dumps({"little_endian": True}, protocol=2),
             pickle.dumps([1, 2, 3], protocol=2), pickle.dumps(["0"], protocol=2)]
    return b"".join(parts) + bytes(range(256)) * 4


def gzip_bytes(data: bytes) -> bytes:
    return gzip.compress(data, mtime=0)


def tar_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def npy_object_array(pickle_data: bytes) -> bytes:
    """Version 1.0 .npy header for a 1-element object array followed by its pickle."""
    header = "{'descr': '|O', 'fortran_order': False, 'shape': (1,), }"
    header += " " * (63 - len(header) - 0) + "\n"
    pad = (-(10 + len(header))) % 64
    header = header[:-1] + " " * pad + "\n"
    return b"\x93NUMPY\x01\x00" + len(header).to_bytes(2, "little") + header.encode() + pickle_data


def npy_numeric() -> bytes:
    header = "{'descr': '<f8', 'fortran_order': False, 'shape': (2,), }"
    pad = (-(10 + len(header) + 1)) % 64
    header += " " * pad + "\n"
    return b"\x93NUMPY\x01\x00" + len(header).to_bytes(2, "little") + header.encode() + bytes(16)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


class _CanaryReduce:
    def __reduce__(self):
        return os.system, ("echo MODGATE_CANARY",)


def reduce_canary_pickle(protocol: int) -> bytes:
    """The os.system canary as the real pickler writes it (GLOBAL up to protocol 3, then STACK_GLOBAL)."""
    return pickle.dumps(_CanaryReduce(), protocol=protocol)       # dumping is not loading
