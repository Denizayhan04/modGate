"""strace parser, against lines recorded from the real runsc (tests/fixtures/gvisor/)."""
from pathlib import Path

from modgate.sandbox import strace

FIX = Path(__file__).parent / "fixtures" / "gvisor" / "selftest_strace.log"


def trace():
    return strace.parse(FIX.read_text(encoding="utf-8"))


def by(trace, name, **kw):
    return [c for c in trace.calls if c.name == name and all(getattr(c, k) == v for k, v in kw.items())]


def test_every_real_line_parses_and_pairs():
    t = trace()
    assert t.lines == 176 and t.unparsed == []
    assert len(t.calls) == 88
    assert t.unmatched_entries == 0
    assert t.result_unknown == 1                       # the cut-off openat of python3.12 (see strace.py)
    assert [c.ret for c in t.calls].count(None) == 1


def test_connect_to_external_address_is_seen_with_its_failure():
    (c,) = [c for c in by(trace(), "connect") if c.sockaddr["addr"] == "1.1.1.1"]
    assert c.sockaddr == {"family": "AF_INET", "addr": "1.1.1.1", "port": "53"}
    assert c.failed and c.errno == 101 and c.errmsg == "network is unreachable"


def test_in_progress_connect_is_not_a_failure_of_the_attempt():
    (c,) = [c for c in by(trace(), "connect") if c.sockaddr["addr"] == "127.0.0.1"]
    assert c.errno == 115 and c.sockaddr["port"] == "9"


def test_write_open_detected_and_path_resolved():
    writes = [c for c in trace().calls if c.opens_for_writing]
    paths = {c.path for c in writes}
    assert {"/etc/probe", "/opt/probe", "/usr/probe", "/input/probe", "/tmp/probe", "/output/probe"} <= paths
    denied = {c.path: c.errno for c in writes}
    assert denied["/etc/probe"] == 13 and denied["/tmp/probe"] is None


def test_read_only_open_is_not_a_write():
    reads = [c for c in trace().calls if c.name == "openat" and not c.opens_for_writing]
    assert reads and all(not c.opens_for_writing for c in reads)
    assert any(c.path == "/input/model" for c in reads)


def test_relative_path_resolves_against_dir_fd():
    line = ("I1216 23:19:50.1  1 strace.go:571] [   1:   1] python3.12 E openat(0x5 /work/dir, 0x7f00 a/../b.txt, "
            "O_WRONLY|O_CREAT, 0o666)")
    (c,) = strace.parse(line).calls
    assert c.path == "/work/dir/b.txt" and c.opens_for_writing and c.ret is None


def test_lines_that_do_not_parse_are_reported_not_dropped():
    t = strace.parse("I1216 23:19:50.1 1 strace.go:1] this is not a syscall line\n"
                     "unrelated line without the marker\n")
    assert t.lines == 1 and len(t.unparsed) == 1 and t.calls == []


def test_exit_without_entry_is_reported():
    t = strace.parse("I1216 23:19:50.1  1 strace.go:609] [   1:   1] python3.12 X openat(AT_FDCWD /tmp, 0x1 /x, "
                     "O_RDONLY, 0o0) = 3 (0x3) (1.0µs)")
    assert len(t.unparsed) == 1


def test_split_args_respects_nesting():
    assert strace.split_args("0x3 socket:[1], 0x7e {Family: AF_INET, Addr: 1.1.1.1}, 0x10") == [
        "0x3 socket:[1]", "0x7e {Family: AF_INET, Addr: 1.1.1.1}", "0x10"]


def test_cut_off_openat_line_is_kept_with_unknown_result():
    t = trace()
    (cut,) = [c for c in t.calls if c.ret is None]
    assert cut.name == "openat" and cut.path == "/opt/modgate-guest/python/bin/python3.12"
    assert cut.failed is None


EXEC = Path(__file__).parent / "fixtures" / "gvisor" / "exec_clone_strace.log"


def exec_trace():
    return strace.parse(EXEC.read_text(encoding="utf-8"))


def test_real_exec_and_clone_lines_parse():
    t = exec_trace()
    assert t.unparsed == []
    (ex,) = [c for c in t.calls if c.name == "execve"]
    assert ex.path == "/usr/bin/true" and ex.ret == 0 and ex.tid == 2 and ex.tgid == 2
    assert any(c.name == "vfork" for c in t.calls)
    assert [c for c in t.calls if c.name == "clone" and c.ret and c.ret > 0]


def test_exit_group_has_an_exit_line_too():
    t = exec_trace()
    (eg,) = [c for c in t.calls if c.name == "exit_group"]
    assert eg.ret == 0 and eg.comm == "true"
