"""Applicability table, unsupported-vs-failed distinction and coverage rule."""
import json
import re
import struct
from pathlib import Path

import pytest
from conftest import make_pickle
from helpers import load_run

from modgate import signals
from modgate.intake import intake
from modgate.signals import Severity
from modgate.static.applicability import TABLE_PATH, load_table
from modgate.static.external import ScanFailure, tools_root
from modgate.static.fickling import FicklingScanner
from modgate.static.modelscan import ModelScanScanner
from modgate.static.opcode import NAME as OPCODE_NAME
from modgate.static.opcode import VERSION as OPCODE_VERSION
from modgate.static.picklescan import PickleScanScanner
from modgate.static.runner import OUT_OF_SCOPE_FORMATS, scan

TABLE = json.loads(TABLE_PATH.read_text(encoding="utf-8"))["analyzers"]


def replay(cls, case):
    """The real wrapper, fed with REAL captured output instead of running the tool."""
    run, version = load_run(cls.name, case)

    class Replay(cls):
        calls = 0

        def analyze(self, path, *, rel=None, fmt=None):
            type(self).calls += 1
            try:
                return self.parse(run, rel)
            except ScanFailure as e:
                return [self.error(rel, e.reason, **e.evidence)]

    sc = Replay()
    sc._version = version
    return sc


def _gguf(p: Path):
    p.write_bytes(b"GGUF" + struct.pack("<IQQ", 3, 0, 0))


def _unknown(p: Path):
    p.write_bytes(b"\x00\x01\x02\x03 not a model")


def _run(gate, tmp_path, name, writer, analyzers):
    store, reg, audit = gate
    writer(tmp_path / name)
    iid = intake(store, reg, audit, tmp_path / name).id
    scan(store, reg, audit, iid, analyzers=analyzers)
    return reg.files(iid)[0]["format"], signals.load(reg, iid, "static")


def kinds(sigs, source_prefix):
    return {(s.severity, s.kind) for s in sigs if s.source.startswith(source_prefix)}


def test_fickling_on_gguf_is_not_applicable_and_never_run(gate, tmp_path):
    fk = replay(FicklingScanner, "benign_pickle")
    fmt, sigs = _run(gate, tmp_path, "m.gguf", _gguf, [fk])
    assert fmt == "gguf" and fk.calls == 0
    assert kinds(sigs, "fickling@") == {(Severity.INFO, "not_applicable")}
    got = {s.kind for s in sigs if s.severity is Severity.ERROR}
    assert got == {"out_of_scope_format", "no_coverage"}


def test_unknown_format_explicit_unsupported_is_info(gate, tmp_path):
    ms = replay(ModelScanScanner, "safetensors")        # real "no supported files" output
    fmt, sigs = _run(gate, tmp_path, "blob.xyz", _unknown, [ms])
    assert fmt == "unknown" and ms.calls == 1
    assert kinds(sigs, "modelscan@") == {(Severity.INFO, "unsupported"), (Severity.INFO, "not_scanned")}
    # nobody completed, so the file is still not accepted
    assert [s.kind for s in sigs if s.severity is Severity.ERROR] == ["no_coverage"]


def test_unknown_format_unsupported_plus_one_success_is_covered(gate, tmp_path):
    analyzers = [replay(ModelScanScanner, "safetensors"), replay(PickleScanScanner, "benign_pickle")]
    _, sigs = _run(gate, tmp_path, "blob.xyz", _unknown, analyzers)
    assert not [s for s in sigs if s.severity is Severity.ERROR]


def test_known_format_unsupported_stays_error(gate, tmp_path):
    ms = replay(ModelScanScanner, "safetensors")
    fmt, sigs = _run(gate, tmp_path, "w.pkl", make_pickle, [ms])
    assert fmt == "pickle"
    assert (Severity.ERROR, "unsupported_format") in kinds(sigs, "modelscan@")


@pytest.mark.parametrize("cls,case", [(ModelScanScanner, "garbage_pickle"), (FicklingScanner, "garbage_pickle"),
                                      (PickleScanScanner, "garbage_pickle")])
def test_real_errors_stay_error_even_for_unknown_format(gate, tmp_path, cls, case):
    _, sigs = _run(gate, tmp_path, "blob.xyz", _unknown, [replay(cls, case)])
    assert (Severity.ERROR, "scan_error") in kinds(sigs, f"{cls.name}@")
    assert not [s for s in sigs if s.kind == "unsupported"]


def test_all_tools_failing_gives_no_coverage(gate, tmp_path):
    missing = [c(venv_root=tmp_path / "none") for c in (PickleScanScanner, ModelScanScanner, FicklingScanner)]
    _, sigs = _run(gate, tmp_path, "w.pkl", make_pickle, missing)
    assert [s.kind for s in sigs if s.severity is Severity.ERROR] == ["scan_error"] * 3 + ["no_coverage"]


def test_one_successful_tool_satisfies_coverage(gate, tmp_path):
    analyzers = [FicklingScanner(venv_root=tmp_path / "none"), replay(PickleScanScanner, "benign_pickle")]
    _, sigs = _run(gate, tmp_path, "w.pkl", make_pickle, analyzers)
    assert not [s for s in sigs if s.kind == "no_coverage"]


@pytest.mark.parametrize("name,payload,fmt", [
    ("m.gguf", b"GGUF" + struct.pack("<IQQ", 3, 0, 0), "gguf"),
    ("m.h5", b"\x89HDF\r\n\x1a\n" + b"\x00" * 32, "hdf5"),
])
def test_out_of_scope_formats_are_errors(gate, tmp_path, name, payload, fmt):
    detected, sigs = _run(gate, tmp_path, name, lambda p: p.write_bytes(payload),
                          [replay(PickleScanScanner, "benign_pickle")])
    assert detected == fmt
    err = next(s for s in sigs if s.kind == "out_of_scope_format")
    assert err.severity is Severity.ERROR
    assert err.evidence["reason"] == "v1 yalnızca pickle tabanlı PyTorch ve safetensors destekler"


def test_out_of_scope_set():
    assert OUT_OF_SCOPE_FORMATS == {"gguf", "onnx", "hdf5", "keras_v3", "tf_savedmodel"}


def test_analyzer_without_entry_is_refused_before_any_change(gate, tmp_path):
    store, reg, audit = gate
    iid = intake(store, reg, audit, make_pickle(tmp_path / "w.pkl")).id

    class Stranger:
        name = "stranger"

    with pytest.raises(ValueError, match="applicability"):
        scan(store, reg, audit, iid, analyzers=[Stranger()])
    assert reg.get(iid)["status"] == "QUARANTINED"


def test_table_matches_pins_and_every_entry_has_a_source():
    table = load_table()
    assert set(table) == {"picklescan", "modelscan", "fickling", "modelaudit", "opcode"}
    root = Path(__file__).parents[1] / "tools"
    for name, entry in TABLE.items():
        if name == OPCODE_NAME:     # in-process: versioned by the module, not by a requirements pin
            assert entry["version"] == OPCODE_VERSION
        else:
            assert f"{name}=={entry['version']}" in (root / f"requirements-{name}.txt").read_text()
        assert all(src.strip() for src in entry["formats"].values())


@pytest.mark.scanner
def test_table_sources_point_to_existing_lines():
    for name, entry in TABLE.items():
        if name == OPCODE_NAME:     # its sources are our own files, without line numbers
            continue
        site = tools_root() / "venvs" / name / "lib" / "python3.12" / "site-packages"
        if not site.is_dir():
            pytest.skip(f"{name} venv missing")
        for source in entry["formats"].values():
            for rel, line in re.findall(r"\b((?!src/)\w+/[\w/]+\.py):(\d+)", source):
                assert int(line) <= len((site / rel).read_text(encoding="utf-8").splitlines()), source


@pytest.mark.parametrize("others,error", [(True, set()), (False, {"no_coverage"})], ids=["covered", "alone"])
def test_fickling_gap_leaves_the_coverage_rule_in_place(gate, tmp_path, others, error):
    analyzers = [replay(FicklingScanner, "unsupported_opcode")]
    if others:
        analyzers.append(replay(PickleScanScanner, "benign_pickle"))
    _, sigs = _run(gate, tmp_path, "m.pkl", make_pickle, analyzers)
    assert {s.kind for s in sigs if s.severity is Severity.ERROR} == error
