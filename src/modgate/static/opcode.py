"""ModGate's own opcode analyzer (stdlib-only; reads bytes, never loads a pickle).

``pickletools.genops`` yields the opcode stream; a small abstract stack (strings, globals,
tuples, everything else "unknown") resolves ``STACK_GLOBAL`` and ``getattr`` arguments.
Pickles inside zip / gzip / bz2 / xz / lzma / zlib / tar containers are read into memory (never written to disk)
under size, ratio, depth and member-count limits; hitting a limit is an ``ERROR``.

Signals (all carry ``location`` = opcode offset, and ``member`` inside containers):

    kind               severity    when
    dangerous_import   CRITICAL    a GLOBAL / STACK_GLOBAL / INST / resolved getattr target is on the
                                   deny list (``denylist.py``)
    unknown_import     SUSPICIOUS  an import that is on no allowlist (or cannot be resolved)
    unlisted_core_import CRITICAL  like unknown_import, but from the stdlib or numpy namespace (a closed set whose
                                   data classes the allowlists enumerate); no reject authority, so the gate treats it
                                   as SUSPICIOUS, the detector profile alarms on it only when namespace_rule is on
    getattr_chain      SUSPICIOUS  getattr / object.__getattribute__ whose target or name cannot be
                                   resolved or is not allowlisted; resolved + allowlisted = no signal;
                                   target on the deny list = dangerous_import
    partial_chain      SUSPICIOUS  functools.partial whose wrapped callable cannot be resolved or is not
                                   allowlisted; resolved + allowlisted = no signal; wrapped callable on
                                   the deny list = dangerous_import
    multiple_stop      SUSPICIOUS  more than one pickle in a stream or data after STOP (the legacy
                                   torch stream, which starts with its magic number, is exempt)
    nested_payload     SUSPICIOUS  a bytes/str constant that is a pickle, zip or gzip (also base64);
                                   nested pickles are analysed too
    parse_error        ERROR       genops failed, stack underflow, bad zip/gzip/bz2/xz/lzma/zlib/tar
    limit_exceeded     ERROR       size / ratio / depth / member limit
    unsupported_format ERROR       unknown top-level content that is not a pickle (the runner turns
                                   this into INFO for files of unknown format)
    scanned            INFO        coverage bookkeeping

Names are compared after Python 2 -> 3 normalisation (``denylist.normalize``).
"""
from __future__ import annotations

import ast
import base64
import binascii
import bz2
import gzip
import io
import lzma
import os
import pickletools
import re
import struct
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from ..signals import Severity, Signal
from . import allowlist as allowlist_mod
from .denylist import is_denied, is_denied_path, normalize

NAME = "opcode"
VERSION = "2"

GETATTR_FUNCS = frozenset({"builtins.getattr", "builtins.object.__getattribute__"})
PARTIAL_FUNCS = frozenset({"functools.partial", "_functools.partial"})
# Wrappers are judged by what they are applied to (at the call), not at the import.
WRAPPERS = GETATTR_FUNCS | PARTIAL_FUNCS
LEGACY_TORCH_MAGIC = 0x1950A86A20F9469CFC6C   # first pickle of the legacy (pre-zip) torch format

_MARK = object()
_STR_OPS = frozenset({"STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE",
                      "SHORT_BINUNICODE", "BINUNICODE8"})
_BYTES_OPS = frozenset({"BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8"})
_PUT_OPS = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
_GET_OPS = frozenset({"GET", "BINGET", "LONG_BINGET"})
_INT_OPS = frozenset({"INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4"})
_PICKLE_NAMES = (".pkl", ".pickle", ".pt", ".pth", ".joblib", ".bin")
_PICKLE_STEMS = {"pickle", "data.pkl"}
_NESTED_PICKLE = re.compile(rb"\x80[\x02-\x05]|c[A-Za-z_][\w.]*\n[A-Za-z_][\w.]*\n")
_B64 = re.compile(r"[A-Za-z0-9+/=\s]+")
_PROTO = re.compile(rb"\x80[\x00-\x05]")
# joblib's compressors (numpy_pickle_utils): gzip, zlib, bz2, xz and legacy lzma ("alone"); the magic numbers are
# those of the formats themselves. A protocol 0-5 pickle never starts with any of them (0x00 and 0xfd are not opcodes).
_BZ2_MAGIC = re.compile(rb"BZh[1-9]")
_XZ_MAGIC = b"\xfd7zXZ\x00"
_LZMA_ALONE_MAGIC = b"\x5d\x00\x00"
_ZLIB_SECOND_BYTES = frozenset({0x01, 0x5E, 0x9C, 0xDA})     # FLG of the four standard zlib compression levels


def _compression(head: bytes) -> str | None:
    """Name of the (non-gzip) compression whose magic starts ``head``, else None."""
    if _BZ2_MAGIC.match(head):
        return "bz2"
    if head.startswith(_XZ_MAGIC):
        return "xz"
    if head.startswith(_LZMA_ALONE_MAGIC):
        return "lzma"
    if len(head) >= 2 and head[0] == 0x78 and head[1] in _ZLIB_SECOND_BYTES and (head[0] * 256 + head[1]) % 31 == 0:
        return "zlib"
    return None


class _ZlibReader:
    """File-like ``read(n)`` over a zlib stream that never inflates more than asked (no decompression bomb)."""

    def __init__(self, f):
        self.f, self.d = f, zlib.decompressobj()

    def read(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n and not self.d.eof:
            buf = self.d.unconsumed_tail or self.f.read(1 << 20)
            if not buf:
                raise EOFError("truncated zlib stream")
            out += self.d.decompress(buf, n - len(out))
        return bytes(out)


@dataclass(frozen=True)
class Limits:
    max_member_bytes: int = 256 << 20     # one decompressed member
    max_total_bytes: int = 512 << 20      # all decompressed bytes of one file
    max_ratio: int = 200                  # decompressed / compressed, only above ``ratio_floor``
    ratio_floor: int = 1 << 20
    max_depth: int = 3                    # archive-in-archive / nested pickle depth
    max_members: int = 10_000
    max_segments: int = 16                # pickles in one stream


class _Fail(Exception):
    def __init__(self, kind: str, reason: str, **evidence):
        super().__init__(reason)
        self.kind, self.reason, self.evidence = kind, reason, evidence


class _Partial:
    """A functools.partial object on the abstract stack (mutable: BUILD can replace its parts)."""

    def __init__(self, target, bound: tuple):
        self.target, self.bound = target, bound


def _items(value) -> tuple | None:
    """The elements of a tuple value, or None if it is not a known tuple."""
    return value[1] if isinstance(value, tuple) and value[0] == "t" else None


class _Ctx:
    def __init__(self, source: str, rel: str, allow: allowlist_mod.AllowList, limits: Limits):
        self.source, self.rel, self.allow, self.limits = source, rel, allow, limits
        self.signals: list[Signal] = []
        self.total_bytes = 0
        self.opcodes = self.globals = self.segments = 0
        self.members_scanned = 0
        self.skipped: list[str] = []
        self.unsupported = False

    def add(self, severity: Severity, kind: str, member: str | None = None, **ev) -> None:
        if member:
            ev["member"] = member
        self.signals.append(Signal(self.source, severity, self.rel, kind, ev))


def _pickle_like(name: str) -> bool:
    base = name.rsplit("/", 1)[-1].lower()
    return base.endswith(_PICKLE_NAMES) or base in _PICKLE_STEMS


class OpcodeAnalyzer:
    name = NAME

    def __init__(self, limits: Limits | None = None, allow: allowlist_mod.AllowList | None = None):
        self.limits = limits or Limits()
        self.allow = allow or allowlist_mod.load()

    def version(self) -> str:
        return VERSION

    @property
    def source(self) -> str:
        return f"{NAME}@{VERSION}"

    # --- entry point -----------------------------------------------------------

    def analyze(self, path: Path, *, rel: str | None = None, fmt: str | None = None) -> list[Signal]:
        rel = rel or Path(path).name
        ctx = _Ctx(self.source, rel, self.allow, self.limits)
        try:
            with open(path, "rb") as f:
                self._route(f, None, ctx, 0, os.path.getsize(path), committed=False)
        except _Fail as e:
            ctx.add(Severity.ERROR, e.kind, reason=e.reason, **e.evidence)
        except Exception as e:  # fail closed
            ctx.add(Severity.ERROR, "parse_error", reason="unexpected_exception",
                    exception=f"{type(e).__name__}: {e}")
        scanned = not ctx.unsupported and (ctx.segments > 0 or ctx.members_scanned > 0)
        ctx.add(Severity.INFO, "scanned" if scanned else "not_scanned",
                segments=ctx.segments, opcodes=ctx.opcodes, globals=ctx.globals,
                members_scanned=ctx.members_scanned, members_skipped=len(ctx.skipped),
                skipped_examples=ctx.skipped[:5], allowlist_sha256=self.allow.sha256)
        return ctx.signals

    # --- content routing -------------------------------------------------------

    def _route(self, f: BinaryIO, member: str | None, ctx: _Ctx, depth: int, compressed: int,
               committed: bool) -> None:
        if depth > ctx.limits.max_depth:
            raise _Fail("limit_exceeded", "max_depth", limit=ctx.limits.max_depth)
        head = f.read(8)
        f.seek(0)
        if head[:4] == b"PK\x03\x04" or head[:4] == b"PK\x05\x06":
            return self._zip(f, member, ctx, depth)
        if head[:2] == b"\x1f\x8b":
            return self._gzip(f, member, ctx, depth, compressed)
        kind = _compression(head)
        if kind is not None:
            return self._decompress(kind, f, member, ctx, depth, compressed)
        if head[:6] == b"\x93NUMPY":
            return self._npy(f, member, ctx, depth)
        f.seek(257)
        is_tar = f.read(5) == b"ustar"
        f.seek(0)
        if is_tar:
            return self._tar(f, member, ctx, depth)
        committed = committed or bool(_PROTO.match(head))
        self._pickle_stream(f, member, ctx, depth, committed)

    def _read_bounded(self, src, ctx: _Ctx, name: str, compressed: int) -> bytes:
        lim = ctx.limits
        data = src.read(lim.max_member_bytes + 1)
        if len(data) > lim.max_member_bytes:
            raise _Fail("limit_exceeded", "member_too_large", member=name, limit=lim.max_member_bytes)
        ctx.total_bytes += len(data)
        if ctx.total_bytes > lim.max_total_bytes:
            raise _Fail("limit_exceeded", "total_too_large", member=name, limit=lim.max_total_bytes)
        if compressed > 0 and len(data) > lim.ratio_floor and len(data) / compressed > lim.max_ratio:
            raise _Fail("limit_exceeded", "ratio_too_high", member=name,
                        ratio=round(len(data) / compressed), limit=lim.max_ratio)
        return data

    def _member(self, data: bytes, name: str, ctx: _Ctx, depth: int, compressed: int) -> None:
        """Analyse one archive member held in memory (or skip it if it is not pickle-like)."""
        sniff = data[:8]
        known = (sniff[:4] in (b"PK\x03\x04", b"PK\x05\x06") or sniff[:2] == b"\x1f\x8b"
                 or sniff[:6] == b"\x93NUMPY" or bool(_PROTO.match(sniff)) or data[257:262] == b"ustar"
                 or _compression(sniff) is not None)
        if not (known or _pickle_like(name)):
            ctx.skipped.append(name)
            return
        ctx.members_scanned += 1
        try:
            self._route(io.BytesIO(data), name, ctx, depth + 1, compressed, committed=_pickle_like(name))
        except _Fail as e:
            ctx.add(Severity.ERROR, e.kind, reason=e.reason, **{"member": name, **e.evidence})

    # --- containers ------------------------------------------------------------

    def _zip(self, f, member, ctx: _Ctx, depth: int) -> None:
        try:
            with zipfile.ZipFile(f) as z:
                infos = [i for i in z.infolist() if not i.is_dir()]
                if len(infos) > ctx.limits.max_members:
                    raise _Fail("limit_exceeded", "too_many_members", count=len(infos),
                                limit=ctx.limits.max_members)
                for info in infos:
                    label = f"{member}!{info.filename}" if member else info.filename
                    with z.open(info) as src:
                        head = src.read(8)
                    if not (_pickle_like(info.filename) or head[:2] in (b"PK", b"\x1f\x8b")
                            or head[:6] == b"\x93NUMPY" or _PROTO.match(head)):
                        ctx.skipped.append(label)
                        continue
                    if info.file_size > ctx.limits.max_member_bytes:
                        ctx.add(Severity.ERROR, "limit_exceeded", label, reason="member_too_large",
                                size=info.file_size, limit=ctx.limits.max_member_bytes)
                        continue
                    try:
                        with z.open(info) as src:
                            data = self._read_bounded(src, ctx, label, info.compress_size)
                    except _Fail as e:
                        ctx.add(Severity.ERROR, e.kind, reason=e.reason, **{"member": label, **e.evidence})
                        continue
                    self._member(data, label, ctx, depth, info.compress_size)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, OSError, ValueError) as e:
            raise _Fail("parse_error", "bad_zip", exception=f"{type(e).__name__}: {e}") from e

    def _gzip(self, f, member, ctx: _Ctx, depth: int, compressed: int) -> None:
        label = f"{member}|gunzip" if member else "gunzip"
        try:
            data = self._read_bounded(gzip.GzipFile(fileobj=f), ctx, label, max(compressed, 1))
        except (gzip.BadGzipFile, EOFError, OSError, zlib.error) as e:
            raise _Fail("parse_error", "bad_gzip", exception=f"{type(e).__name__}: {e}") from e
        ctx.members_scanned += 1
        self._route(io.BytesIO(data), label, ctx, depth + 1, len(data), committed=False)

    def _decompress(self, kind: str, f, member, ctx: _Ctx, depth: int, compressed: int) -> None:
        """bz2 / xz / lzma / zlib stream, inflated in memory under the same limits as gzip."""
        label = f"{member}|un{kind}" if member else f"un{kind}"
        try:
            if kind == "bz2":
                src = bz2.BZ2File(f)
            elif kind == "zlib":
                src = _ZlibReader(f)
            else:
                src = lzma.LZMAFile(f, format=lzma.FORMAT_XZ if kind == "xz" else lzma.FORMAT_ALONE)
            data = self._read_bounded(src, ctx, label, max(compressed, 1))
        except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError) as e:
            raise _Fail("parse_error", f"bad_{kind}", exception=f"{type(e).__name__}: {e}") from e
        ctx.members_scanned += 1
        self._route(io.BytesIO(data), label, ctx, depth + 1, len(data), committed=False)

    def _tar(self, f, member, ctx: _Ctx, depth: int) -> None:
        try:
            with tarfile.open(fileobj=f, mode="r:") as t:
                count = 0
                for info in t:
                    count += 1
                    if count > ctx.limits.max_members:
                        raise _Fail("limit_exceeded", "too_many_members", limit=ctx.limits.max_members)
                    if not info.isfile():
                        continue
                    label = f"{member}!{info.name}" if member else info.name
                    if not _pickle_like(info.name):
                        head = t.extractfile(info).read(8)
                        if not (head[:2] in (b"PK", b"\x1f\x8b") or head[:6] == b"\x93NUMPY"
                                or _PROTO.match(head)):
                            ctx.skipped.append(label)
                            continue
                    if info.size > ctx.limits.max_member_bytes:
                        ctx.add(Severity.ERROR, "limit_exceeded", label, reason="member_too_large",
                                size=info.size, limit=ctx.limits.max_member_bytes)
                        continue
                    try:
                        data = self._read_bounded(t.extractfile(info), ctx, label, 0)
                    except _Fail as e:
                        ctx.add(Severity.ERROR, e.kind, reason=e.reason, **{"member": label, **e.evidence})
                        continue
                    self._member(data, label, ctx, depth, 0)
        except (tarfile.TarError, EOFError, OSError) as e:
            raise _Fail("parse_error", "bad_tar", exception=f"{type(e).__name__}: {e}") from e

    def _npy(self, f, member, ctx: _Ctx, depth: int) -> None:
        try:
            f.read(6)
            major = f.read(2)[0]
            n = struct.unpack("<H", f.read(2))[0] if major == 1 else struct.unpack("<I", f.read(4))[0]
            if n > 1 << 20:
                raise _Fail("parse_error", "npy_header_too_large", size=n)
            header = ast.literal_eval(f.read(n).decode("latin-1"))
            descr = header["descr"]
        except _Fail:
            raise
        except Exception as e:
            raise _Fail("parse_error", "bad_npy_header", exception=f"{type(e).__name__}: {e}") from e
        ctx.members_scanned += 1
        if "O" in str(descr):                  # object arrays are stored as a pickle
            self._pickle_stream(f, member, ctx, depth, committed=True)

    # --- pickle ----------------------------------------------------------------

    def _pickle_stream(self, f, member, ctx: _Ctx, depth: int, committed: bool) -> None:
        seg = 0
        legacy = False
        while True:
            start = f.tell()
            try:
                magic = self._segment(f, member, ctx, depth, seg)
            except _Fail as e:
                if seg == 0:
                    if not committed and e.kind == "parse_error":
                        ctx.unsupported = True
                        ctx.add(Severity.ERROR, "unsupported_format", member, reason="not_a_pickle_stream",
                                detail=e.reason)
                        return
                    raise
                if not legacy:       # legacy torch ends with raw storage data, which is expected
                    ctx.add(Severity.SUSPICIOUS, "multiple_stop", member, reason="data_after_stop_not_a_pickle",
                            segments=seg, trailing_from=start, detail=e.reason)
                return
            if seg == 0:
                legacy = magic
            seg += 1
            ctx.segments += 1
            if not f.read(1):
                if seg > 1 and not legacy:
                    ctx.add(Severity.SUSPICIOUS, "multiple_stop", member, reason="multiple_pickles", segments=seg)
                return
            f.seek(-1, 1)
            if legacy and seg >= 5:      # magic, protocol, sys_info, object, storage keys; raw data follows
                return
            if not legacy and seg >= ctx.limits.max_segments:
                ctx.add(Severity.SUSPICIOUS, "multiple_stop", member, reason="too_many_pickles", segments=seg)
                return

    def _segment(self, f, member, ctx: _Ctx, depth: int, seg: int) -> bool:
        """Run one pickle (up to STOP). True if it is the legacy torch magic-number pickle."""
        stack: list = []
        memo: dict = {}
        refs = calls = 0
        ints: list[int] = []

        def pop(n: int) -> list:
            if len(stack) < n:
                raise _Fail("parse_error", "stack_underflow")
            out = stack[len(stack) - n:]
            del stack[len(stack) - n:]
            return out

        def top():
            if not stack:
                raise _Fail("parse_error", "stack_underflow")
            return stack[-1]

        try:
            for op, arg, pos in pickletools.genops(f):
                ctx.opcodes += 1
                name = op.name
                if name == "STOP":
                    break
                if name == "MARK":
                    stack.append(_MARK)
                elif name in _STR_OPS:
                    stack.append(("s", arg))
                    if len(arg) >= 64:
                        self._payload(arg, pos, member, ctx, depth)
                elif name in _BYTES_OPS:
                    stack.append(None)
                    if len(arg) >= 16:
                        self._payload(arg, pos, member, ctx, depth)
                elif name in _PUT_OPS:
                    memo[arg] = top()
                elif name == "MEMOIZE":
                    memo[len(memo)] = top()
                elif name in _GET_OPS:
                    stack.append(memo.get(arg))
                elif name == "DUP":
                    stack.append(top())
                elif name == "GLOBAL":
                    module, _, attr = arg.partition(" ")
                    val, was_ref = self._import(module, attr, pos, name, member, ctx)
                    refs += was_ref
                    stack.append(val)
                elif name == "STACK_GLOBAL":
                    mod_v, attr_v = pop(2)
                    if (isinstance(mod_v, tuple) and mod_v[0] == "s"
                            and isinstance(attr_v, tuple) and attr_v[0] == "s"):
                        val, was_ref = self._import(mod_v[1], attr_v[1], pos, name, member, ctx)
                        refs += was_ref
                    else:
                        ctx.add(Severity.SUSPICIOUS, "unknown_import", member, reason="unresolved_stack_global",
                                opcode=name, location=f"pos {pos}")
                        val = None
                    stack.append(val)
                elif name == "BUILD":
                    obj, state = pop(2)
                    if isinstance(obj, _Partial):   # state: (func, args, kwargs, namespace)
                        parts = _items(state)
                        bound = _items(parts[1]) if parts and len(parts) == 4 else None
                        if bound is None:
                            ctx.add(Severity.SUSPICIOUS, "partial_chain", member, reason="state_unresolved",
                                    location=f"pos {pos}")
                        else:
                            calls += self._judge(parts[0], bound, pos, member, ctx)
                            obj.target, obj.bound = parts[0], bound
                        stack.append(obj)
                    else:
                        stack.append(None)
                elif name in ("EXT1", "EXT2", "EXT4"):
                    ctx.add(Severity.SUSPICIOUS, "unknown_import", member, reason="extension_registry",
                            opcode=name, code=arg, location=f"pos {pos}")
                    stack.append(None)
                else:
                    if name in _INT_OPS and seg == 0 and len(ints) < 4:
                        ints.append(arg if isinstance(arg, int) else 0)
                    result = self._generic(op, arg, pos, stack, pop, member, ctx)
                    if name == "INST":
                        module, _, attr = arg.partition(" ")
                        self._import(module, attr, pos, name, member, ctx)
                    elif name == "REDUCE":
                        fn, args = result
                        res, used = self._call(fn, args, pos, member, ctx)
                        calls += used
                        stack.append(res)
                        continue
                    stack.extend(result)
        except _Fail:
            raise
        except Exception as e:
            raise _Fail("parse_error", "genops_failed", exception=f"{type(e).__name__}: {e}") from e
        if refs > calls:
            ctx.add(Severity.SUSPICIOUS, "getattr_chain", member, reason="referenced_not_called",
                    references=refs, calls=calls)
        return ints == [LEGACY_TORCH_MAGIC]

    def _generic(self, op, arg, pos, stack, pop, member, ctx):
        """Pop what the opcode consumes (honouring MARK slices); return the values to push."""
        name = op.name
        before = op.stack_before
        sl: list = []
        if pickletools.markobject in before:
            k = before.index(pickletools.markobject)
            mi = next((i for i in range(len(stack) - 1, -1, -1) if stack[i] is _MARK), None)
            if mi is None:
                raise _Fail("parse_error", "mark_not_found")
            sl = stack[mi + 1:]
            del stack[mi:]
            popped = pop(k)
        else:
            popped = pop(len(before))
        if name == "TUPLE":
            return [("t", tuple(sl))]
        if name in ("TUPLE1", "TUPLE2", "TUPLE3"):
            return [("t", tuple(popped))]
        if name == "EMPTY_TUPLE":
            return [("t", ())]
        if name == "REDUCE":
            return popped
        return [None] * len(op.stack_after)

    def _import(self, module: str, attr: str, pos: int, opname: str, member, ctx: _Ctx):
        module, attr = normalize(module, attr)
        full = f"{module}.{attr}"
        ctx.globals += 1
        if full in WRAPPERS:
            return ("g", full), 1
        ev = {"module": module, "name": attr, "opcode": opname, "location": f"pos {pos}"}
        if is_denied(module, attr):
            ctx.add(Severity.CRITICAL, "dangerous_import", member, **ev)
        elif not ctx.allow.allows(full):
            ns = ctx.allow.core_namespace(module)
            if ns:
                # not on the deny list, not on the allowlist, but in a namespace whose data classes we can enumerate
                ctx.add(Severity.CRITICAL, "unlisted_core_import", member, namespace=ns, **ev)
            else:
                ctx.add(Severity.SUSPICIOUS, "unknown_import", member, **ev)
        return ("g", full), 0

    def _call(self, fn, args, pos: int, member, ctx: _Ctx):
        """REDUCE: what the call returns, and how many wrapper references it consumed."""
        if isinstance(fn, _Partial):
            rest = _items(args)
            merged = None if rest is None else ("t", fn.bound + rest)
            return self._call(fn.target, merged, pos, member, ctx)
        if not (isinstance(fn, tuple) and fn[0] == "g" and fn[1] in WRAPPERS):
            return None, 0
        if fn[1] in GETATTR_FUNCS:
            return self._getattr(args, pos, member, ctx), 1
        items = _items(args)
        if not items:
            ctx.add(Severity.SUSPICIOUS, "partial_chain", member, reason="arguments_unresolved",
                    location=f"pos {pos}")
            return None, 1
        return _Partial(items[0], items[1:]), 1 + self._judge(items[0], items[1:], pos, member, ctx)

    def _judge(self, target, bound: tuple, pos: int, member, ctx: _Ctx) -> int:
        """Judge the callable a partial wraps; returns how many wrapper references it consumed."""
        loc = f"pos {pos}"
        if isinstance(target, _Partial):
            return self._judge(target.target, target.bound + bound, pos, member, ctx)
        if not (isinstance(target, tuple) and target[0] == "g"):
            ctx.add(Severity.SUSPICIOUS, "partial_chain", member, reason="target_unresolved", location=loc)
            return 0
        full = target[1]
        if full in GETATTR_FUNCS:
            if len(bound) < 2:      # judged when the partial is called; never called = referenced_not_called
                return 0
            self._getattr(("t", bound[:2]), pos, member, ctx)       # partial(getattr, obj, "name")
            return 1
        if full in PARTIAL_FUNCS:
            if bound:
                return 1 + self._judge(bound[0], bound[1:], pos, member, ctx)
            ctx.add(Severity.SUSPICIOUS, "partial_chain", member, reason="target_unresolved", location=loc)
            return 1
        if is_denied_path(full):
            module, _, attr = full.rpartition(".")
            ctx.add(Severity.CRITICAL, "dangerous_import", member, module=module, name=attr,
                    via="partial", location=loc)
        elif not ctx.allow.allows(full):
            ctx.add(Severity.SUSPICIOUS, "partial_chain", member, reason="target_not_allowlisted",
                    target=full, location=loc)
        return 0

    def _getattr(self, args, pos: int, member, ctx: _Ctx):
        loc = f"pos {pos}"

        def unresolved(reason: str, **ev):
            ctx.add(Severity.SUSPICIOUS, "getattr_chain", member, reason=reason, location=loc, **ev)
            return None

        if not (isinstance(args, tuple) and args[0] == "t" and len(args[1]) == 2):
            return unresolved("arguments_unresolved")
        target, nm = args[1]
        if not (isinstance(nm, tuple) and nm[0] == "s"):
            return unresolved("name_unresolved")
        if not (isinstance(target, tuple) and target[0] == "g"):
            return unresolved("target_not_a_global", name=nm[1])
        full = f"{target[1]}.{nm[1]}"
        if is_denied_path(full):
            ctx.add(Severity.CRITICAL, "dangerous_import", member, module=target[1], name=nm[1],
                    via="getattr", location=loc)
        elif ctx.allow.allows(full):
            pass
        elif ctx.allow.allows(target[1]):
            unresolved("attribute_not_allowlisted", target=target[1], name=nm[1])
        else:
            unresolved("target_not_allowlisted", target=target[1], name=nm[1])
        return ("g", full)

    def _payload(self, data, pos: int, member, ctx: _Ctx, depth: int) -> None:
        """A bytes/str constant that is itself a pickle, zip or gzip (optionally base64)."""
        if isinstance(data, str):
            s = data.strip()
            if len(s) < 64 or not _B64.fullmatch(s):
                return
            try:
                raw, enc = base64.b64decode(s), "base64"
            except (binascii.Error, ValueError):
                return
        else:
            raw, enc = bytes(data), "raw"
        if raw[:4] == b"PK\x03\x04":
            kind = "zip"
        elif raw[:2] == b"\x1f\x8b":
            kind = "gzip"
        elif _NESTED_PICKLE.match(raw):
            kind = "pickle"
        else:
            return
        ev = {"encoding": enc, "size": len(raw), "payload": kind, "location": f"pos {pos}"}
        if kind == "pickle":
            sub = _Ctx(ctx.source, ctx.rel, ctx.allow, ctx.limits)
            label = f"{member or ''}>nested@{pos}"
            parsed = False
            if depth < ctx.limits.max_depth:
                try:
                    self._pickle_stream(io.BytesIO(raw), label, sub, depth + 1, committed=True)
                    parsed = True
                except _Fail:
                    parsed = False
            ctx.signals.extend(s for s in sub.signals if s.severity is not Severity.ERROR)
            ctx.opcodes += sub.opcodes
            ctx.globals += sub.globals
            ev["parses"] = parsed
        ctx.add(Severity.SUSPICIOUS, "nested_payload", member, **ev)

