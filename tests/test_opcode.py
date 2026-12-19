"""Behaviour of the in-process opcode analyzer: a positive and a negative case per signal kind.

Synthetic canary samples only; the analyzer reads bytes and nothing is ever loaded.
"""
import pytest
import samplegen as sg

from modgate.signals import Severity
from modgate.static.allowlist import AllowList
from modgate.static.allowlist import load as load_allowlist
from modgate.static.denylist import is_denied_path
from modgate.static.opcode import Limits, OpcodeAnalyzer


def run(tmp_path, data: bytes, **kwargs):
    p = tmp_path / "sample.bin"
    p.write_bytes(data)
    return OpcodeAnalyzer(**kwargs).analyze(p, rel="sample.bin")


def findings(sigs):
    """Everything except coverage bookkeeping."""
    return [s for s in sigs if s.kind not in {"scanned", "not_scanned"}]


def of_kind(sigs, kind):
    return [s for s in sigs if s.kind == kind]


def reasons(sigs, kind):
    return {s.evidence.get("reason") for s in of_kind(sigs, kind)}


@pytest.mark.parametrize("protocol", range(6))
def test_benign_pickle_has_no_findings_on_any_protocol(tmp_path, protocol):
    sigs = run(tmp_path, sg.benign_pickle(protocol))
    assert findings(sigs) == []
    assert [s.kind for s in sigs] == ["scanned"]


@pytest.mark.parametrize("protocol", range(6))
def test_dangerous_import_on_any_protocol(tmp_path, protocol):
    (hit,) = of_kind(run(tmp_path, sg.reduce_canary_pickle(protocol)), "dangerous_import")
    assert hit.severity is Severity.CRITICAL
    assert (hit.evidence["module"], hit.evidence["name"]) == ("os", "system") or \
        (hit.evidence["module"], hit.evidence["name"]) == ("posix", "system")
    assert hit.evidence["location"].startswith("pos ")


def test_stack_global_is_resolved(tmp_path):
    (hit,) = of_kind(run(tmp_path, sg.stack_global_call("os", "system")), "dangerous_import")
    assert hit.evidence["opcode"] == "STACK_GLOBAL"


def test_unknown_import_and_allowlisted_import(tmp_path):
    (hit,) = findings(run(tmp_path, sg.global_call("modgate_demo", "Thing", protocol=2)))
    assert (hit.severity, hit.kind) == (Severity.SUSPICIOUS, "unknown_import")
    assert findings(run(tmp_path, sg.global_call("collections", "OrderedDict", protocol=2))) == []


def test_deny_list_wins_over_allow_list(tmp_path):
    allow = AllowList(frozenset({"os.system"}), ("os.",), "test")
    assert of_kind(run(tmp_path, sg.global_call("os", "system", protocol=2), allow=allow), "dangerous_import")


def test_getattr_resolved_to_a_denied_name(tmp_path):
    data = sg.getattr_call("torch", "serialization", "load", arg="MODGATE_CANARY")
    (hit,) = of_kind(run(tmp_path, data), "dangerous_import")
    assert hit.severity is Severity.CRITICAL and hit.evidence["via"] == "getattr"


def test_getattr_resolved_and_allowlisted_is_silent(tmp_path):
    allow = AllowList(frozenset({"demo.obj", "demo.obj.ok"}), (), "test")
    assert findings(run(tmp_path, sg.getattr_call("demo", "obj", "ok"), allow=allow)) == []


@pytest.mark.parametrize("allowed,reason", [
    (frozenset({"demo.obj"}), "attribute_not_allowlisted"),
    (frozenset(), "target_not_allowlisted"),
])
def test_getattr_not_allowlisted(tmp_path, allowed, reason):
    sigs = run(tmp_path, sg.getattr_call("demo", "obj", "other"), allow=AllowList(allowed, (), "test"))
    assert reason in reasons(sigs, "getattr_chain")


def test_getattr_on_an_unresolvable_target(tmp_path):
    sigs = run(tmp_path, sg.getattr_of_call_result())
    assert "target_not_a_global" in reasons(sigs, "getattr_chain")


def test_multiple_stop(tmp_path):
    two = sg.benign_pickle(2) * 2
    assert reasons(run(tmp_path, two), "multiple_stop") == {"multiple_pickles"}
    trailing = sg.benign_pickle(2) + b"\xff\xff trailing"
    assert reasons(run(tmp_path, trailing), "multiple_stop") == {"data_after_stop_not_a_pickle"}


def test_second_pickle_in_a_stream_is_analysed(tmp_path):
    data = sg.benign_pickle(2) + sg.global_call("os", "system", protocol=2)
    assert of_kind(run(tmp_path, data), "dangerous_import")


def test_legacy_torch_stream_is_not_multiple_stop(tmp_path):
    assert findings(run(tmp_path, sg.legacy_torch_stream())) == []


def test_nested_pickle_in_bytes(tmp_path):
    sigs = run(tmp_path, sg.pickle_of_bytes(sg.global_call("os", "system", protocol=2)))
    (hit,) = of_kind(sigs, "nested_payload")
    assert hit.evidence["payload"] == "pickle" and hit.evidence["parses"] is True
    assert of_kind(sigs, "dangerous_import")


def test_nested_pickle_in_base64_string(tmp_path):
    inner = sg.global_call("os", "system", arg="echo MODGATE_CANARY " * 3, protocol=2)
    (hit,) = of_kind(run(tmp_path, sg.pickle_of_bytes(sg.b64(inner))), "nested_payload")
    assert hit.evidence["encoding"] == "base64"


def test_plain_bytes_are_not_a_nested_payload(tmp_path):
    assert findings(run(tmp_path, sg.pickle_of_bytes(bytes(256)))) == []


@pytest.mark.parametrize("data", [b"\x80\x04\x95", b"\x80\x02\x86."], ids=["truncated", "stack_underflow"])
def test_broken_pickle_is_parse_error(tmp_path, data):
    sigs = run(tmp_path, data)
    assert [s.severity for s in of_kind(sigs, "parse_error")] == [Severity.ERROR]
    assert of_kind(sigs, "not_scanned")


def test_unknown_content_is_unsupported_not_clean(tmp_path):
    sigs = run(tmp_path, b"\x00\x01\x02\x03 not a model")
    assert [s.severity for s in of_kind(sigs, "unsupported_format")] == [Severity.ERROR]
    assert of_kind(sigs, "not_scanned")


CANARY = sg.global_call("os", "system", protocol=2)


@pytest.mark.parametrize("data", [
    sg.gzip_bytes(CANARY),
    sg.tar_bytes({"data.pkl": CANARY}),
    sg.gzip_bytes(sg.tar_bytes({"data.pkl": CANARY})),
    sg.npy_object_array(CANARY),
], ids=["gzip", "tar", "tar.gz", "npy_object"])
def test_pickle_inside_a_container_is_analysed(tmp_path, data):
    assert of_kind(run(tmp_path, data), "dangerous_import")


def test_torch_zip_member_is_named(tmp_path):
    p = sg.write_canary_torch_zip(tmp_path / "m.pt")
    (hit,) = of_kind(OpcodeAnalyzer().analyze(p, rel="m.pt"), "dangerous_import")
    assert hit.file == "m.pt" and hit.evidence["member"] == "archive/data.pkl"


def test_numeric_npy_has_no_findings(tmp_path):
    assert findings(run(tmp_path, sg.npy_numeric())) == []


@pytest.mark.parametrize("data,limits,reason", [
    (sg.gzip_bytes(bytes(1 << 16)), Limits(ratio_floor=1024, max_ratio=10), "ratio_too_high"),
    (sg.gzip_bytes(bytes(4096)), Limits(max_member_bytes=1024), "member_too_large"),
    (sg.tar_bytes({"a.pkl": CANARY, "b.pkl": CANARY}), Limits(max_total_bytes=len(CANARY)), "total_too_large"),
    (sg.tar_bytes({"a.pkl": CANARY, "b.pkl": CANARY}), Limits(max_members=1), "too_many_members"),
    (sg.gzip_bytes(sg.gzip_bytes(CANARY)), Limits(max_depth=1), "max_depth"),
], ids=["ratio", "member", "total", "members", "depth"])
def test_limits_are_errors(tmp_path, data, limits, reason):
    sigs = run(tmp_path, data, limits=limits)
    assert reason in reasons(sigs, "limit_exceeded")
    assert {s.severity for s in of_kind(sigs, "limit_exceeded")} == {Severity.ERROR}


@pytest.mark.parametrize("module,name", [
    ("posixpath", "os.system"),
    ("ntpath", "os.system"),
    ("random", "_os.system"),
    ("shutil", "sys.modules"),
    ("demo.helpers", "subprocess.Popen"),
    ("posixpath", "os.sys.modules"),
])
def test_reexported_dangerous_name_is_critical(tmp_path, module, name):
    (hit,) = of_kind(run(tmp_path, sg.stack_global_call(module, name)), "dangerous_import")
    assert hit.severity is Severity.CRITICAL


def test_reexported_module_reached_through_getattr(tmp_path):
    data = sg.getattr_call("posixpath", "os", "system")
    (hit,) = of_kind(run(tmp_path, data), "dangerous_import")
    assert hit.evidence["via"] == "getattr"


@pytest.mark.parametrize("module,name", [
    ("demo.sys_info", "Record"),        # similar, not the same
    ("demo", "os_utils.Config"),
    ("demo", "builtins.frozenset"),     # harmless builtin
    ("demo.layers", "code.Encoder"),    # ordinary submodule name
])
def test_lookalike_names_are_not_critical(tmp_path, module, name):
    sigs = run(tmp_path, sg.stack_global_call(module, name))
    assert not of_kind(sigs, "dangerous_import")


def test_no_allowlisted_name_is_caught_by_the_deny_list():
    allow = load_allowlist()
    assert not [n for n in allow.exact if is_denied_path(n)]
    assert not [p for p in allow.prefixes if is_denied_path(p.rstrip("."))]


ALLOW_DEMO = AllowList(frozenset({"demo.fn", "demo.obj", "demo.obj.ok"}), (), "test")


def test_partial_of_a_dangerous_callable_is_critical(tmp_path):
    sigs = run(tmp_path, sg.partial_call("os", "system", "echo MODGATE_CANARY"))
    assert {s.severity for s in of_kind(sigs, "dangerous_import")} == {Severity.CRITICAL}
    assert "partial" in {s.evidence.get("via") for s in of_kind(sigs, "dangerous_import")}


def test_partial_of_an_allowlisted_callable_is_silent(tmp_path):
    assert findings(run(tmp_path, sg.partial_call("demo", "fn", "x"), allow=ALLOW_DEMO)) == []


def test_partial_of_an_unknown_callable_is_suspicious(tmp_path):
    sigs = run(tmp_path, sg.partial_call("demo", "other"))
    assert "target_not_allowlisted" in reasons(sigs, "partial_chain")
    assert {s.severity for s in findings(sigs)} == {Severity.SUSPICIOUS}


def test_partial_of_an_unresolvable_callable_is_suspicious(tmp_path):
    sigs = run(tmp_path, sg.partial_of_call_result())
    assert "target_unresolved" in reasons(sigs, "partial_chain")
    assert not of_kind(sigs, "dangerous_import")


@pytest.mark.parametrize("build", [sg.partial_of_getattr, sg.partial_getattr_then_call])
def test_partial_wrapping_getattr_is_resolved(tmp_path, build):
    bad = run(tmp_path, build("posixpath", "os", "system"))
    assert [s.evidence["via"] for s in of_kind(bad, "dangerous_import")] == ["getattr"]
    assert findings(run(tmp_path, build("demo", "obj", "ok"), allow=ALLOW_DEMO)) == []


def test_partial_state_cannot_hide_a_getattr(tmp_path):
    allow = AllowList(frozenset({"demo.fn"}), (), "test")
    sigs = run(tmp_path, sg.partial_with_state("demo", "fn", "__builtin__", "getattr"), allow=allow)
    assert "referenced_not_called" in reasons(sigs, "getattr_chain")


def test_partial_referenced_but_never_called_is_suspicious(tmp_path):
    sigs = run(tmp_path, sg.proto(2) + b"cfunctools\npartial\n.")
    assert "referenced_not_called" in reasons(sigs, "getattr_chain")


@pytest.mark.parametrize("name", ["_make_function", "_builtin_type"])
def test_cloudpickle_function_builders_stay_critical(tmp_path, name):
    (hit,) = of_kind(run(tmp_path, sg.global_call("cloudpickle.cloudpickle", name, protocol=2)),
                     "dangerous_import")
    assert hit.severity is Severity.CRITICAL


# --- gadgets found in the first dev measurement (each entry in denylist.py cites its upstream source) ---------

NEW_GADGETS = [
    ("doctest", "_normalize_module"), ("xmlrpc.server", "resolve_dotted_attribute"),
    ("unittest.mock", "_dot_lookup"), ("unittest.mock", "_importer"), ("trace", "CoverageResults"),
    ("lib2to3.refactor", "RefactoringTool"), ("lib2to3.tests.test_refactor", "TestRefactoringTool"),
    ("lib2to3.fixer_util", "attr_chain"), ("sympy.parsing.sympy_parser", "eval_expr"),
    ("sympy.parsing.sympy_parser", "parse_expr"), ("sympy.core.sympify", "sympify"), ("sympy", "lazy_function"),
    ("sympy.core.cache", "lazy_function"), ("sympy.external.importtools", "import_module"),
    ("sympy.external.tests.test_codegen", "try_run"), ("numpy.distutils.cpuinfo", "command_info"),
    ("numpy.distutils.command.build_src", "subst_vars"), ("numpy.lib.npyio", "loadtxt"), ("numpy", "load"),
    ("numpy.lib._npyio_impl", "genfromtxt")]
NOT_GADGETS = [("numpy.core.multiarray", "_reconstruct"), ("numpy", "ndarray"), ("numpy", "dtype"),
               ("numpy._core.multiarray", "scalar"), ("sympy.core.symbol", "Symbol"), ("sympy.core.numbers", "Integer"),
               ("xmlrpc.client", "Fault"), ("unittest.mock", "Mock"), ("trace", "Trace"), ("doctest", "DocTest"),
               ("collections", "OrderedDict")]


@pytest.mark.parametrize("module,name", NEW_GADGETS)
def test_newly_listed_gadgets_are_critical(tmp_path, module, name):
    data = b"\x80\x02c" + module.encode() + b"\n" + name.encode() + b"\n)R."       # bytes only; never loaded
    (hit,) = of_kind(run(tmp_path, data), "dangerous_import")
    assert hit.severity is Severity.CRITICAL and is_denied_path(f"{module}.{name}")


@pytest.mark.parametrize("module,name", NOT_GADGETS)
def test_related_but_ordinary_names_stay_unlisted(module, name):
    assert not is_denied_path(f"{module}.{name}")


def test_every_deny_entry_names_its_source():
    from modgate.static.denylist import DENY, SOURCES
    assert set(DENY) == set(SOURCES) and all(len(s) > 12 for s in SOURCES.values())


# --- joblib compressors: bz2, xz, legacy lzma, zlib (bytes are inflated in memory; nothing is loaded) -----------

import bz2  # noqa: E402
import gzip  # noqa: E402
import io  # noqa: E402
import lzma  # noqa: E402
import tarfile  # noqa: E402
import zlib  # noqa: E402

CANARY = b"\x80\x02cos\nsystem\n(S'echo MODGATE_CANARY'\ntR."
CLEAN = b"\x80\x02}q\x00(X\x01\x00\x00\x00aK\x01u."
CODECS = {
    "zlib": zlib.compress,
    "bz2": bz2.compress,
    "xz": lzma.compress,
    "lzma": lambda b: lzma.compress(b, format=lzma.FORMAT_ALONE),
    "gzip": gzip.compress,
}


@pytest.mark.parametrize("codec", CODECS)
def test_compressed_canary_is_critical_like_the_plain_one(tmp_path, codec):
    sigs = run(tmp_path, CODECS[codec](CANARY))
    (hit,) = of_kind(sigs, "dangerous_import")
    assert hit.severity is Severity.CRITICAL and not of_kind(sigs, "unsupported_format")
    assert of_kind(sigs, "scanned") and not of_kind(sigs, "parse_error")


@pytest.mark.parametrize("codec", CODECS)
def test_compressed_clean_pickle_is_scanned_without_findings(tmp_path, codec):
    sigs = run(tmp_path, CODECS[codec](CLEAN))
    assert findings(sigs) == [] or {s.severity for s in findings(sigs)} == {Severity.INFO}
    assert of_kind(sigs, "scanned") and not of_kind(sigs, "not_scanned")


@pytest.mark.parametrize("codec", ["zlib", "bz2", "xz", "lzma"])
def test_truncated_stream_is_a_parse_error_not_clean(tmp_path, codec):
    data = CODECS[codec](CANARY * 50)
    sigs = run(tmp_path, data[: len(data) // 2])
    assert of_kind(sigs, "parse_error") and not of_kind(sigs, "scanned")


@pytest.mark.parametrize("codec", ["zlib", "bz2", "xz", "lzma"])
def test_decompression_bomb_hits_the_limit_without_inflating_it(tmp_path, codec):
    bomb = CODECS[codec](CLEAN + b"\x00" * (50 << 20))                 # 50 MB of zeros, a few KB compressed
    sigs = run(tmp_path, bomb, limits=Limits(max_member_bytes=1 << 20))
    assert [s.evidence["reason"] for s in of_kind(sigs, "limit_exceeded")] == ["member_too_large"]
    ratio = run(tmp_path, bomb, limits=Limits(ratio_floor=1 << 20, max_ratio=100))
    assert of_kind(ratio, "limit_exceeded")


def test_compression_inside_compression_respects_the_depth_limit(tmp_path):
    data = CANARY
    for _ in range(5):
        data = zlib.compress(data)
    sigs = run(tmp_path, data)
    assert [s.evidence["reason"] for s in of_kind(sigs, "limit_exceeded")] == ["max_depth"]
    assert not of_kind(run(tmp_path, zlib.compress(zlib.compress(CANARY))), "limit_exceeded")
    assert of_kind(run(tmp_path, zlib.compress(zlib.compress(CANARY))), "dangerous_import")


def test_compressed_pickle_inside_a_tar_member_is_found(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        blob = bz2.compress(CANARY)
        info = tarfile.TarInfo("model.pkl")
        info.size = len(blob)
        tf.addfile(info, io.BytesIO(blob))
    (hit,) = of_kind(run(tmp_path, buf.getvalue()), "dangerous_import")
    assert hit.severity is Severity.CRITICAL and "unbz2" in hit.evidence["member"]


@pytest.mark.parametrize("data", [b"x" + b"\x00" * 40, b"x\x9d" + b"abc" * 20, b"BZ" + b"hello" * 8,
                                  b"\x5d\x01\x02" + b"q" * 30, b"\xfd7zXY" + b"q" * 30])
def test_lookalike_bytes_are_not_mistaken_for_compressed_pickles(tmp_path, data):
    from modgate.static.opcode import _compression
    assert _compression(data[:8]) is None
    sigs = run(tmp_path, data)
    assert not of_kind(sigs, "dangerous_import") and not of_kind(sigs, "scanned")


def test_protocol_pickles_never_look_compressed():
    from modgate.static.opcode import _compression
    for proto in range(6):
        assert _compression(bytes([0x80, proto]) + b"N.") is None
    assert _compression(b"cos\nsystem\n") is None and _compression(b"]q\x00.") is None
