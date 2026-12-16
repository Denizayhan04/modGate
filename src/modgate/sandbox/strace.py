"""Parser for gVisor's ``--strace`` log (stdlib-only; reads text, never a model).

The format was taken from real ``runsc release-20261207.4`` output (tests/fixtures/gvisor/):

    I1216 23:19:50.875662  1 strace.go:568] [   1:   1] python3.12 E connect(0x3 socket:[1], 0x7eb {...}, 0x10)
    I1216 23:19:50.875695  1 strace.go:606] [   1:   1] python3.12 X connect(..same..) = -1 errno=101 (network ..)

``E`` is the syscall entry, ``X`` its exit (``exit_group`` also gets an ``X`` with ``= 0``). An
entry that has no exit at all is possible when the container is killed mid-call. The line format is
a debug log, not an API: any line that mentions ``strace.go`` but does not parse is counted and
returned, so the caller can fail closed instead of silently seeing fewer events.

Observed quirk: some ``openat`` lines (a path that ends the argument list early) are cut off
after the path, with no closing parenthesis and, on the exit line, no ``= result``. Those
calls are kept with ``ret=None`` and counted in ``Trace.result_unknown``.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

LINE = re.compile(
    r"^[IWDE]\d{4} (?P<ts>\d\d:\d\d:\d\d\.\d+)\s+\d+ strace\.go:\d+\] "
    r"\[\s*(?P<tgid>\d+):\s*(?P<tid>\d+)\] (?P<comm>\S+) (?P<phase>[EX]) (?P<name>\w+)\((?P<args>.*?)\)?"
    r"(?: = (?P<ret>-?\d+)(?: \(0x[0-9a-f]+\))?(?: errno=(?P<errno>\d+) \((?P<errmsg>[^)]*)\))?)?"
    r"(?: \([^)]*\))?$")
PATH_ARG = re.compile(r"0x[0-9a-f]+ (?P<path>[^,]*)")
DIRFD_ARG = re.compile(r"^(?:AT_FDCWD|0x[0-9a-f]+) (?P<dir>/[^,]*)")
SOCKADDR = re.compile(r"\{Family: (?P<family>\w+)(?:, Addr: (?P<addr>[^,}]+))?(?:, Port: (?P<port>\d+))?"
                      r"(?:, Path: (?P<path>[^}]*))?\}")
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")


@dataclass(frozen=True)
class Syscall:
    name: str
    args: str
    tgid: int
    tid: int
    comm: str
    ts: str
    ret: int | None          # None: the syscall never returned
    errno: int | None
    errmsg: str | None

    @property
    def failed(self) -> bool | None:
        return None if self.ret is None else self.ret < 0

    @property
    def path(self) -> str | None:
        """First path argument, resolved against the directory fd when it is relative."""
        parts = split_args(self.args)
        if self.name in ("openat", "unlinkat", "mkdirat", "fchmodat", "faccessat", "newfstatat", "renameat",
                         "renameat2", "linkat", "symlinkat", "execveat"):
            base = DIRFD_ARG.match(parts[0]) if parts else None
            m = PATH_ARG.match(parts[1]) if len(parts) > 1 else None
            return _join(base.group("dir") if base else None, m.group("path") if m else None)
        m = PATH_ARG.match(parts[0]) if parts else None
        return posixpath.normpath(m.group("path")) if m and m.group("path").startswith("/") else (
            m.group("path") if m else None)

    @property
    def opens_for_writing(self) -> bool:
        return self.name in ("open", "openat", "creat") and (
            self.name == "creat" or any(flag in self.args for flag in WRITE_FLAGS))

    @property
    def sockaddr(self) -> dict | None:
        m = SOCKADDR.search(self.args)
        return {k: v for k, v in m.groupdict().items() if v is not None} if m else None


@dataclass
class Trace:
    calls: list[Syscall] = field(default_factory=list)
    unparsed: list[str] = field(default_factory=list)     # strace.go lines that did not parse
    lines: int = 0                                          # strace.go lines seen
    unmatched_entries: int = 0                              # E lines with no X (killed / exit_group)
    result_unknown: int = 0                                 # exits that carry no "= result" (see module doc)


def split_args(args: str) -> list[str]:
    """Split on top-level commas (braces and brackets nest)."""
    out, depth, cur = [], 0, []
    for ch in args:
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur).strip())
    return out


def _join(directory: str | None, path: str | None) -> str | None:
    if path is None:
        return None
    if path.startswith("/") or not directory:
        return posixpath.normpath(path) if path.startswith("/") else path
    return posixpath.normpath(posixpath.join(directory, path))


def parse(text: str) -> Trace:
    """Pair entry/exit lines per thread; keep one Syscall per call, in order of entry."""
    trace = Trace()
    pending: dict[int, tuple[int, dict]] = {}              # tid -> (index in calls, groups)
    for raw in text.splitlines():
        if "strace.go" not in raw:
            continue
        trace.lines += 1
        m = LINE.match(raw)
        if not m:
            trace.unparsed.append(raw[:300])
            continue
        g = m.groupdict()
        tid = int(g["tid"])
        if g["phase"] == "E":
            if tid in pending:
                trace.unmatched_entries += 1
            trace.calls.append(Syscall(g["name"], g["args"], int(g["tgid"]), tid, g["comm"], g["ts"],
                                       None, None, None))
            pending[tid] = (len(trace.calls) - 1, g)
            continue
        entry = pending.pop(tid, None)
        if entry is None or trace.calls[entry[0]].name != g["name"]:
            trace.unparsed.append(raw[:300])                # an exit with no matching entry
            continue
        idx, _ = entry
        if g["ret"] is None:
            trace.result_unknown += 1
        old = trace.calls[idx]
        trace.calls[idx] = Syscall(old.name, old.args, old.tgid, old.tid, old.comm, old.ts,
                                   int(g["ret"]) if g["ret"] is not None else None,
                                   int(g["errno"]) if g["errno"] else None, g["errmsg"])
    trace.unmatched_entries += len(pending)
    return trace
