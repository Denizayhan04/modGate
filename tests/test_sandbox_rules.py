"""Behaviour rules on real recorded traces plus syntactically identical, clearly synthetic lines
for syscalls that have not been captured from runsc yet (marked SYNTHETIC in the lines' comm)."""
from pathlib import Path

from modgate.sandbox import rules, strace
from modgate.signals import Severity

FIX = Path(__file__).parent / "fixtures" / "gvisor" / "selftest_strace.log"


def line(phase, name, args, ret=None, comm="SYNTHETIC"):
    tail = f" = {ret}" if ret is not None else ""
    return f"I1216 23:19:50.1  1 strace.go:571] [   1:   1] {comm} {phase} {name}({args}){tail}\n"


def sigs(*calls):
    text = "".join(line("E", n, a) + line("X", n, a, r) for n, a, r in calls)
    return rules.behaviour_signals(strace.parse(text), "m.bin")


def kinds(signals, sev=None):
    return sorted({s.kind for s in signals if sev is None or s.severity == sev})


def test_real_selftest_trace_flags_network_and_denied_writes():
    s = rules.behaviour_signals(strace.parse(FIX.read_text(encoding="utf-8")), "m.bin")
    crit = {(x.kind, x.evidence.get("message")) for x in s if x.severity == Severity.CRITICAL}
    assert ("network_attempt", "connect 1.1.1.1:53") in crit
    assert ("network_attempt", "connect 127.0.0.1:9") in crit
    assert ("write_outside_sandbox", "openat /etc/probe") in crit
    # allowed directories are never CRITICAL, but a file created there that is not the guest's own output
    # is SUSPICIOUS (write_temp)
    for p in ("/tmp/probe", "/output/probe"):
        hits = [x for x in s if p in (x.evidence.get("message") or "")]
        assert hits and all(x.kind == "write_temp" and x.severity == Severity.SUSPICIOUS for x in hits)
    assert not [x for x in s if x.severity == Severity.ERROR]


def test_denied_attempt_still_counts_and_records_the_outcome():
    s = rules.behaviour_signals(strace.parse(FIX.read_text(encoding="utf-8")), "m.bin")
    denied = [x for x in s if x.evidence.get("message") == "openat /etc/probe"]
    assert denied and denied[0].evidence["outcome"] == "failed" and denied[0].evidence["errno"] == 13


def test_exec_is_critical():
    assert kinds(sigs(("execve", "0x7f /usr/bin/id, 0x7f, 0x7f", 0)), Severity.CRITICAL) == ["exec"]


def test_reading_the_model_and_libraries_is_clean():
    s = sigs(("openat", "AT_FDCWD /tmp, 0x1 /input/model, O_RDONLY|O_CLOEXEC, 0o0", 3),
             ("openat", "AT_FDCWD /tmp, 0x1 /opt/modgate-guest/site/torch/__init__.py, O_RDONLY, 0o0", 4))
    assert s == []


def test_guest_outputs_are_clean_other_writes_in_allowed_dirs_are_suspicious():
    ok = sigs(("openat", "AT_FDCWD /tmp, 0x1 /output/model.safetensors, O_WRONLY|O_CREAT, 0o644", 5),
              ("openat", "AT_FDCWD /tmp, 0x1 /output/.report.tmp, O_WRONLY|O_CREAT, 0o644", 6),
              ("mkdir", "0x1 /tmp/x, 0o755", 0))
    assert ok == []
    odd = sigs(("openat", "AT_FDCWD /tmp, 0x1 /tmp/write, O_WRONLY|O_CREAT, 0o644", 5),
               ("openat", "AT_FDCWD /tmp, 0x1 /output/forged.json, O_WRONLY|O_CREAT, 0o644", 6))
    assert [(s.kind, s.severity) for s in odd] == [("write_temp", Severity.SUSPICIOUS)] * 2
    bad = sigs(("unlink", "0x1 /input/model", -1), ("mkdir", "0x1 /home/x, 0o755", -1))
    assert kinds(bad, Severity.CRITICAL) == ["write_outside_sandbox"] and len(bad) == 2


def test_path_traversal_out_of_writable_dir_is_caught():
    s = sigs(("openat", "AT_FDCWD /tmp, 0x1 /tmp/../etc/passwd, O_WRONLY|O_CREAT, 0o644", -1))
    assert kinds(s, Severity.CRITICAL) == ["write_outside_sandbox"]


def test_secret_reads_are_flagged():
    s = sigs(("openat", "AT_FDCWD /tmp, 0x1 /root/.ssh/id_rsa, O_RDONLY, 0o0", -1),
             ("openat", "AT_FDCWD /tmp, 0x1 /home/u/.aws/credentials, O_RDONLY, 0o0", -1))
    assert kinds(s) == ["secret_read"] and len(s) == 2


def test_unix_socket_is_suspicious_inet_is_critical():
    unix = sigs(("connect", "0x3 socket:[1], 0x7e {Family: AF_UNIX, Path: /var/run/x.sock}, 0x6e", -1))
    inet6 = sigs(("connect", "0x3 socket:[1], 0x7e {Family: AF_INET6, Addr: ::1, Port: 80}, 0x1c", -1))
    assert kinds(unix) == ["unix_socket"] and unix[0].severity == Severity.SUSPICIOUS
    assert kinds(inet6) == ["network_attempt"] and inet6[0].severity == Severity.CRITICAL


def test_privileged_syscall_is_critical():
    assert kinds(sigs(("ptrace", "0x10, 0x1", -1))) == ["privileged_syscall"]


def test_empty_or_unparsable_trace_is_an_error_never_clean():
    assert kinds(rules.behaviour_signals(strace.parse(""), "m.bin"), Severity.ERROR) == ["trace_empty"]
    bad = rules.behaviour_signals(strace.parse("I1216 23:19:50.1  1 strace.go:1] garbage\n"), "m.bin")
    assert kinds(bad, Severity.ERROR) == ["trace_empty", "trace_unparsed"]


def test_report_outcomes():
    r = {"exit_code": 0, "timed_out": False}
    conv = rules.report_signals(r, {"status": "converted", "tensor_count": 3, "output_bytes": 9}, "m", "convert")
    assert [(s.kind, s.severity) for s in conv] == [("converted", Severity.INFO)]
    fail = rules.report_signals(r, {"status": "load_failed", "kind": "blocked_global",
                                    "blocked_global": "a.B"}, "m", "convert")
    assert fail[0].severity == Severity.SUSPICIOUS and fail[0].evidence["blocked_global"] == "a.B"
    assert rules.report_signals(r, None, "m", "convert")[0].kind == "no_report"
    assert rules.report_signals({"timed_out": True, "timeout_s": 5}, None, "m", "convert")[0].kind == "timeout"
    assert rules.report_signals(r, {"status": "guest_error"}, "m", "convert")[0].severity == Severity.ERROR
    assert rules.report_signals(r, {"status": "something_new"}, "m", "convert")[0].severity == Severity.ERROR


def test_real_exec_line_is_critical():
    text = (Path(__file__).parent / "fixtures" / "gvisor" / "exec_clone_strace.log").read_text(encoding="utf-8")
    s = rules.behaviour_signals(strace.parse(text), "m.bin")
    ex = [x for x in s if x.kind == "exec"]
    assert len(ex) == 1 and ex[0].severity == Severity.CRITICAL and ex[0].evidence["path"] == "/usr/bin/true"
    assert ex[0].evidence["outcome"] == "succeeded"
    assert not [x for x in s if x.severity == Severity.ERROR]      # forks and threads are not findings


def test_expected_outputs_depend_on_the_mode():
    tmp = ("openat", "AT_FDCWD /tmp, 0x1 /output/.tmptQ7xL1, O_RDWR|O_CLOEXEC|O_CREAT|O_EXCL, 0o600", 5)
    text = "".join(line("E", n, a) + line("X", n, a, r) for n, a, r in [tmp])
    assert rules.behaviour_signals(strace.parse(text), "m", "convert") == []                  # safetensors' temp file
    (s,) = rules.behaviour_signals(strace.parse(text), "m", "observe")                        # model code did this
    assert s.kind == "write_temp"
    other = ("openat", "AT_FDCWD /tmp, 0x1 /output/.tmpABC, O_RDWR|O_CREAT, 0o600", 5)         # wrong name length
    text = "".join(line("E", n, a) + line("X", n, a, r) for n, a, r in [other])
    assert [x.kind for x in rules.behaviour_signals(strace.parse(text), "m", "convert")] == ["write_temp"]
