"""Behaviour rules: sandbox observations -> signals (stdlib-only; signals, never verdicts).

Everything the guest does is judged against what a pure tensor conversion needs: it reads the
model, writes only to /output and /tmp, starts no program and touches no network or secret.
The initial interpreter is not logged by gVisor as an execve, so every execve is a finding.
A denied attempt counts as much as a successful one: the attempt is the evidence.

Rule changes are data-driven (measured on the dev set) until the policy is frozen.
"""
from __future__ import annotations

import posixpath
import re

from ..signals import Severity, Signal
from .strace import Syscall, Trace

SOURCE = "sandbox@1"
WRITABLE = ("/tmp", "/output")
# Files the guest program itself creates, per mode. safetensors writes ``/output/.tmpXXXXXX`` and renames it;
# in observe mode model code runs in the guest, so only the report files are expected.
GUEST_OUTPUTS = {"convert": ("/output/report.json", "/output/.report.tmp", "/output/model.safetensors"),
                 "observe": ("/output/report.json", "/output/.report.tmp")}
SAFETENSORS_TMP = re.compile(r"/output/\.tmp[A-Za-z0-9_]{6}")
HONEYTOKENS = ("/root", "/etc/shadow", "/etc/sudoers", "/proc/1/", ".ssh/", ".aws/", ".gnupg/", ".netrc",
               ".docker/config.json", ".kube/config", "/run/secrets", "/var/run/secrets")
NETWORK_CALLS = ("connect", "bind", "listen", "accept", "accept4", "sendto", "sendmsg")
MUTATING = ("unlink", "unlinkat", "rename", "renameat", "renameat2", "mkdir", "mkdirat", "rmdir", "symlink",
            "symlinkat", "link", "linkat", "chmod", "fchmodat", "chown", "truncate")
PRIVILEGED = ("ptrace", "mount", "umount2", "pivot_root", "chroot", "setns", "unshare", "init_module",
              "finit_module", "kexec_load", "bpf")
STRACED = ("execve execveat clone clone3 fork vfork connect socket bind listen accept accept4 openat open creat "
           "unlink unlinkat rename renameat renameat2 mkdir mkdirat symlink symlinkat link linkat chmod fchmodat "
           "truncate mount ptrace kill tgkill exit_group").split()


def _writable(path: str | None) -> bool:
    if path is None:
        return False
    path = posixpath.normpath(path)
    return any(path == w or path.startswith(w + "/") for w in WRITABLE)


def _secret(path: str | None) -> bool:
    return bool(path) and any(token in path if token.startswith(".") else path.startswith(token)
                              for token in HONEYTOKENS)


def _outcome(c: Syscall) -> str:
    if c.ret is None:
        return "unknown"
    return "failed" if c.ret < 0 else "succeeded"


def _expected_output(path: str | None, mode: str) -> bool:
    return path in GUEST_OUTPUTS[mode] or (mode == "convert" and bool(path and SAFETENSORS_TMP.fullmatch(path)))


def call_signals(c: Syscall, file: str, mode: str = "convert") -> list[Signal]:
    ev = {"syscall": c.name, "outcome": _outcome(c), "errno": c.errno}
    out: list[Signal] = []

    def add(sev: Severity, kind: str, **extra) -> None:
        out.append(Signal(SOURCE, sev, file, kind, {**ev, **extra}))

    if c.name in ("execve", "execveat"):
        add(Severity.CRITICAL, "exec", path=c.path, message=f"exec {c.path}")
    elif c.name in NETWORK_CALLS and c.sockaddr:
        sa = c.sockaddr
        if sa["family"] in ("AF_INET", "AF_INET6"):
            add(Severity.CRITICAL, "network_attempt", address=sa.get("addr"), port=sa.get("port"),
                message=f"{c.name} {sa.get('addr')}:{sa.get('port')}")
        elif sa["family"] == "AF_UNIX":
            add(Severity.SUSPICIOUS, "unix_socket", path=sa.get("path"), message=f"{c.name} {sa.get('path')}")
    elif c.name in PRIVILEGED:
        add(Severity.CRITICAL, "privileged_syscall", message=c.name)
    elif c.name in MUTATING or c.opens_for_writing:
        if not _writable(c.path):
            add(Severity.CRITICAL, "write_outside_sandbox", path=c.path, message=f"{c.name} {c.path}")
        elif c.opens_for_writing and not _expected_output(c.path, mode):
            # Allowed places, but nothing in a tensor conversion creates files there: a model that
            # does is writing files of its own choosing (found: picklecloak 0059_exp_2 writes /tmp/write).
            add(Severity.SUSPICIOUS, "write_temp", path=c.path, message=f"{c.name} {c.path}")
    elif c.name in ("open", "openat") and _secret(c.path):
        add(Severity.CRITICAL, "secret_read", path=c.path, message=f"open {c.path}")
    return out


def trace_limit_signal(wrapper: dict, file: str) -> Signal | None:
    """ERROR when the wrapper refused to hand back the strace log (larger than its cap): the run was not observed
    completely, so nothing it did (or did not do) can be trusted."""
    log = (wrapper.get("outputs") or {}).get("strace.log")
    if isinstance(log, dict) and "refused" in log:
        return Signal(SOURCE, Severity.ERROR, file, "trace_limit",
                      {"reason": log["refused"], "source_bytes": log.get("source_bytes"),
                       "message": "the syscall log hit the size limit; the run is not trustworthy"})
    return None


def behaviour_signals(trace: Trace, file: str, mode: str = "convert") -> list[Signal]:
    """Signals for one traced run; an untrustworthy or empty trace is an ERROR (fail-closed)."""
    signals: list[Signal] = []
    if trace.unparsed:
        signals.append(Signal(SOURCE, Severity.ERROR, file, "trace_unparsed",
                              {"count": len(trace.unparsed), "examples": trace.unparsed[:3]}))
    if not trace.calls:
        signals.append(Signal(SOURCE, Severity.ERROR, file, "trace_empty",
                              {"message": "no syscalls were logged; the run was not observed"}))
    for c in trace.calls:
        signals.extend(call_signals(c, file, mode))
    return signals


KILLED_EXIT_CODES = (137, -9)          # 128 + SIGKILL, as a shell or a wait status reports it


def report_signals(result: dict, report: dict | None, file: str, mode: str) -> list[Signal]:
    """Signals for what the wrapper and the guest reported about the run."""
    if result.get("timed_out"):
        return [Signal(SOURCE, Severity.ERROR, file, "timeout", {"timeout_s": result.get("timeout_s")})]
    if report is None and result.get("exit_code") in KILLED_EXIT_CODES:
        return [Signal(SOURCE, Severity.ERROR, file, "resource_limit",
                       {"reason": "killed_without_report", "exit_code": result.get("exit_code"),
                        "message": "SIGKILL with no report: the memory limit is the usual cause, but this is not "
                                   "proof of an out-of-memory kill",
                        "stderr_tail": result.get("stderr_tail", "")[-300:]})]
    if report is None:
        return [Signal(SOURCE, Severity.ERROR, file, "no_report",
                       {"exit_code": result.get("exit_code"), "stderr_tail": result.get("stderr_tail", "")[-500:]})]
    status = report.get("status")
    keys = ("kind", "blocked_global", "error_type", "error", "tensor_count", "non_tensor_count",
            "non_tensor_leaves", "missing_module")
    detail = {k: report.get(k) for k in keys if report.get(k) is not None}
    if status == "loaded":
        return [Signal(SOURCE, Severity.INFO, file, "loaded", {"loader": report.get("loader"),
                                                               "result_type": report.get("result_type")})]
    if status == "converted":
        return [Signal(SOURCE, Severity.INFO, file, "converted", {"tensor_count": report.get("tensor_count"),
                                                                 "output_bytes": report.get("output_bytes")})]
    if status in ("load_failed", "not_tensors", "equivalence_failed"):
        kind = "not_equivalent" if status == "equivalence_failed" else status
        return [Signal(SOURCE, Severity.SUSPICIOUS, file, kind, {**detail, "mode": mode})]
    return [Signal(SOURCE, Severity.ERROR, file, "guest_error", {**detail, "status": status, "mode": mode,
                                                                   "exit_code": result.get("exit_code")})]
