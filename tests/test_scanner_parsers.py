"""Parser tests against REAL captured tool output (tests/fixtures, see capture.py)."""
import json
import stat
import sys

import pytest
from helpers import load_run

from modgate.signals import Severity
from modgate.static.external import RunResult, ScanFailure
from modgate.static.fickling import FicklingScanner
from modgate.static.modelaudit import ModelAuditScanner
from modgate.static.modelscan import ModelScanScanner
from modgate.static.picklescan import PickleScanScanner

CLASSES = {c.name: c for c in (PickleScanScanner, ModelScanScanner, FicklingScanner, ModelAuditScanner)}
TOOLS = sorted(CLASSES)


def parse(tool: str, case: str):
    run, version = load_run(tool, case)
    sc = CLASSES[tool]()
    sc._version = version
    return sc, run, sc.parse(run, "m.bin")


def sevs(signals):
    return {s.severity for s in signals}


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("case", ["canary_pickle", "canary_disguised", "canary_torch_zip"])
def test_canary_is_critical(tool, case):
    sc, _, sigs = parse(tool, case)
    assert Severity.CRITICAL in sevs(sigs)
    assert all(s.source == f"{tool}@{sc.version()}" for s in sigs)
    assert any(s.kind == "scanned" for s in sigs)


@pytest.mark.parametrize("tool", TOOLS)
def test_benign_has_only_coverage(tool):
    _, _, sigs = parse(tool, "benign_pickle")
    assert [(s.severity, s.kind) for s in sigs] == [(Severity.INFO, "scanned")]


def test_picklescan_unparsable_file_is_error_even_with_exit_0():
    _, run, sigs = parse("picklescan", "garbage_pickle")
    assert run.exit_code == 0  # the tool itself says "fine"
    assert Severity.ERROR in sevs(sigs)


def test_picklescan_zip_member_reported():
    _, _, sigs = parse("picklescan", "canary_torch_zip")
    crit = next(s for s in sigs if s.severity is Severity.CRITICAL)
    assert crit.evidence == {"module": "os", "name": "system", "member": "archive/data.pkl"}


def test_modelscan_unparsable_and_unsupported_are_errors():
    _, _, sigs = parse("modelscan", "garbage_pickle")
    assert Severity.ERROR in sevs(sigs)
    assert "unsupported_format" not in {s.kind for s in sigs}   # a parse error is not a refusal
    assert [s.kind for s in sigs if s.severity is Severity.INFO] == ["not_scanned"]
    _, _, sigs = parse("modelscan", "safetensors")
    assert {s.kind for s in sigs} == {"unsupported_format", "not_scanned"}


def test_fickling_parse_failure_is_error():
    for case in ("garbage_pickle", "safetensors"):
        run, version = load_run("fickling", case)
        assert run.exit_code == 2
        sc = FicklingScanner()
        sc._version = version
        with pytest.raises(ScanFailure) as e:
            sc.parse(run, "m.bin")
        assert e.value.reason == "fickling_error"


def test_fickling_zip_member_label_in_evidence():
    _, _, sigs = parse("fickling", "canary_torch_zip")
    assert {s.evidence.get("member") for s in sigs} == {"archive/data.pkl"}


def test_modelaudit_incomplete_coverage_is_its_own_suspicious_kind():
    for case in ("garbage_pickle", "canary_pickle"):
        _, _, sigs = parse("modelaudit", case)
        inc = [s for s in sigs if s.kind == "incomplete_coverage"]
        assert inc and {s.severity for s in inc} == {Severity.SUSPICIOUS}
        assert Severity.ERROR not in sevs(sigs)


def test_modelaudit_analysis_limits_are_not_critical():
    _, _, sigs = parse("modelaudit", "canary_pickle")     # real output has limit findings
    limits = [s for s in sigs if "limit" in s.evidence.get("message", "")
              or "did not complete" in s.evidence.get("message", "")]
    assert limits and all((s.severity, s.kind) == (Severity.SUSPICIOUS, "incomplete_coverage") for s in limits)
    assert any(s.severity is Severity.CRITICAL and "os.system" in s.evidence["message"] for s in sigs)


def test_default_timeout_is_300s():
    assert {cls().timeout for cls in CLASSES.values()} == {300}


@pytest.mark.parametrize("change", [{"has_errors": True}, {}])
def test_modelaudit_real_errors_stay_error(change):
    run, version = load_run("modelaudit", "benign_pickle")
    sc = ModelAuditScanner()
    sc._version = version
    report = json.dumps({**json.loads(run.report), **change})
    exit_code = run.exit_code if change else 2
    sigs = sc.parse(RunResult(exit_code, run.stdout, run.stderr, report, run.target), "m.bin")
    assert Severity.ERROR in sevs(sigs)


def test_modelaudit_info_notices_are_not_emitted_as_findings():
    _, _, sigs = parse("modelaudit", "canary_pickle")
    assert all(s.evidence.get("severity") != "info" for s in sigs if s.kind == "modelaudit_issue")


@pytest.mark.parametrize("tool", TOOLS)
def test_unexpected_exit_code_is_failure(tool):
    run, version = load_run(tool, "benign_pickle")
    sc = CLASSES[tool]()
    sc._version = version
    bad = RunResult(77, run.stdout, run.stderr, run.report, run.target)
    with pytest.raises(ScanFailure) as e:
        sc.parse(bad, "m.bin")
    assert e.value.reason == "unexpected_exit_code"


@pytest.mark.parametrize("tool", ["modelscan", "fickling", "modelaudit"])
def test_unparsable_report_is_failure(tool):
    run, version = load_run(tool, "benign_pickle")
    sc = CLASSES[tool]()
    sc._version = version
    bad = RunResult(run.exit_code, run.stdout, run.stderr, "{not json", run.target)
    with pytest.raises(ScanFailure):
        sc.parse(bad, "m.bin")
    bad = RunResult(run.exit_code, run.stdout, run.stderr, None, run.target)
    with pytest.raises(ScanFailure) as e:
        sc.parse(bad, "m.bin")
    assert e.value.reason == "missing_report"


def test_picklescan_unparsable_output_is_failure():
    sc = PickleScanScanner()
    sc._version = "x"
    with pytest.raises(ScanFailure):
        sc.parse(RunResult(0, "hello", "", None, "t.pkl"), "m.bin")


# --- fail-closed driver behaviour (no real tool needed) ----------------------------------

@pytest.mark.parametrize("tool", TOOLS)
def test_missing_venv_gives_error_signal(tool, tmp_path):
    p = tmp_path / "m.pkl"
    p.write_bytes(b"N.")
    sigs = CLASSES[tool](venv_root=tmp_path / "no-venvs").analyze(p, rel="m.pkl", fmt="pickle")
    assert [(s.severity, s.kind) for s in sigs] == [(Severity.ERROR, "scan_error")]
    assert sigs[0].evidence["reason"] == "scanner_not_installed"
    assert sigs[0].file == "m.pkl"


def _fake_venv(root, name, script):
    b = root / name / "bin"
    b.mkdir(parents=True)
    (b / "python").symlink_to(sys.executable)
    exe = b / name
    exe.write_text("#!/bin/sh\n" + script)
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)


def test_timeout_gives_error_signal(tmp_path):
    _fake_venv(tmp_path, "picklescan", "sleep 5\n")
    p = tmp_path / "m.pkl"
    p.write_bytes(b"N.")
    sigs = PickleScanScanner(venv_root=tmp_path, timeout=0.5).analyze(p, rel="m.pkl", fmt="pickle")
    assert [(s.severity, s.kind) for s in sigs] == [(Severity.ERROR, "scan_error")]
    assert sigs[0].evidence["reason"] == "timeout"


def test_tool_crash_gives_error_signal(tmp_path):
    _fake_venv(tmp_path, "picklescan", "echo boom >&2\nexit 139\n")
    p = tmp_path / "m.pkl"
    p.write_bytes(b"N.")
    sigs = PickleScanScanner(venv_root=tmp_path).analyze(p, rel="m.pkl", fmt="pickle")
    assert sigs[0].severity is Severity.ERROR and sigs[0].kind == "scan_error"
    assert "boom" in sigs[0].evidence["stderr_tail"]


def test_scanner_runs_with_telemetry_disabled_and_scrubbed_env(tmp_path):
    env = ModelAuditScanner(venv_root=tmp_path).env(tmp_path)
    assert env["PROMPTFOO_DISABLE_TELEMETRY"] == "1" and env["NO_ANALYTICS"] == "1"
    assert "HOME" in env and env["HOME"] == str(tmp_path)
    assert set(env) == {"PATH", "HOME", "LANG", "PYTHONIOENCODING", "PROMPTFOO_DISABLE_TELEMETRY",
                        "NO_ANALYTICS", "HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "NO_COLOR", "TERM"}


def test_fickling_unsupported_opcode_is_a_gap_not_an_error():
    _, _, sigs = parse("fickling", "unsupported_opcode")
    assert sevs(sigs) == {Severity.INFO}
    assert [s.kind for s in sigs] == ["unsupported", "not_scanned"]
    assert sigs[0].evidence["opcode"] == "BYTEARRAY8"


@pytest.mark.parametrize("stderr", [
    "Traceback (most recent call last):\nValueError: boom",
    "NotImplementedError: TODO: Add support for Opcode NOT_AN_OPCODE",
    "NotImplementedError: TODO: Add support for Opcode BYTEARRAY8\nKilled",
], ids=["other_crash", "unknown_name", "not_the_last_line"])
def test_fickling_other_crashes_stay_errors(stderr):
    run = RunResult(exit_code=1, stdout="", stderr=stderr, report=None, target="m.pkl")
    with pytest.raises(ScanFailure):
        FicklingScanner().parse(run, "m.pkl")


# --- multi-pickle streams (legacy torch.save): fickling writes one JSON report per pickle ---------------------

def _fk(*severities, exit_code=1, tail=""):
    body = "".join(json.dumps({"severity": s, "analysis": "x", "detailed_results": {}}, indent=4) for s in severities)
    return RunResult(exit_code, "", "", body + tail, "m.pkl")


def test_fickling_concatenated_reports_worst_severity_decides():
    sigs = FicklingScanner().parse(_fk("LIKELY_SAFE", "LIKELY_UNSAFE", "LIKELY_SAFE"), "m.pkl")
    assert [s.kind for s in sigs] == ["fickling_finding", "scanned"]
    assert sigs[0].severity == Severity.CRITICAL and sigs[1].evidence["pickles"] == 3
    only_safe = FicklingScanner().parse(_fk("LIKELY_SAFE", "LIKELY_SAFE", exit_code=0), "m.pkl")
    assert [s.kind for s in only_safe] == ["scanned"]
    assert FicklingScanner().parse(_fk("LIKELY_SAFE", "SUSPICIOUS"), "m.pkl")[0].severity == Severity.SUSPICIOUS


@pytest.mark.parametrize("run", [
    _fk("LIKELY_SAFE", tail="{broken"),
    _fk("LIKELY_SAFE", "NOT_A_SEVERITY"),
    _fk(),
    RunResult(1, "", "", "[1]", "m.pkl"),
], ids=["trailing_garbage", "unknown_severity_in_later_report", "empty", "not_an_object"])
def test_fickling_concatenated_reports_stay_fail_closed(run):
    with pytest.raises(ScanFailure):
        FicklingScanner().parse(run, "m.pkl")


def test_fickling_exit_unsafe_with_only_safe_reports_is_inconsistent():
    with pytest.raises(ScanFailure):
        FicklingScanner().parse(_fk("LIKELY_SAFE", "LIKELY_SAFE", exit_code=1), "m.pkl")


# --- legacy torch streams keep a torch-style name so picklescan reads past the first pickle -------------------

def test_normalize_keeps_a_torch_name_for_legacy_torch_streams(tmp_path):
    from modgate.static.normalize import LEGACY_TORCH_MAGIC, normalized_name
    from modgate.static.normalize import normalized as norm
    legacy = tmp_path / "pytorch_model.pkl"
    legacy.write_bytes(LEGACY_TORCH_MAGIC + b"." + b"\x00" * 8)
    with norm(legacy, "pickle") as p:
        assert p.suffix == ".bin"
    plain = tmp_path / "model.bin"
    plain.write_bytes(b"\x80\x02}.")
    with norm(plain, "pickle") as p:
        assert p.suffix == ".pkl"                                  # ordinary pickles still get .pkl
    assert normalized_name("a.pt", "pickle", legacy_torch=True) == "a.pt"
    assert normalized_name("a.bin", "pickle", legacy_torch=False) == "a.pkl"
    assert normalized_name("a.pkl", "pytorch_zip", legacy_torch=True) == "a.pt"   # only plain pickle streams
