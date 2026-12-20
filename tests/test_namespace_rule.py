"""detector.namespace_rule: stdlib / numpy imports on no list are CRITICAL ``unlisted_core_import`` (alarm only when
the rule is on), the model-level aggregation of the bench and the resource-limit column."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest
import samplegen as sg

from modgate.bench.metrics import Observation, model_level
from modgate.decide import evaluate, evaluate_detector, load_policy
from modgate.sandbox.rules import report_signals, trace_limit_signal
from modgate.signals import Severity, Signal
from modgate.static.allowlist import load as load_allowlist
from modgate.static.opcode import OpcodeAnalyzer

POLICY = load_policy()
FILE = {"path": "m.pkl", "format": "pickle", "risk": "high"}


def analyze(tmp_path, data: bytes):
    p = tmp_path / "s.bin"
    p.write_bytes(data)
    return [s for s in OpcodeAnalyzer().analyze(p, rel="s.bin") if s.kind != "scanned"]


# --- the analyzer ------------------------------------------------------------------------------------------------

CORE = [("xml.dom.pulldom", "parse", "stdlib"), ("numpy.lib.format", "open_memmap", "numpy"),
        ("builtins", "print", "stdlib"), ("sched", "scheduler", "stdlib")]


@pytest.mark.parametrize("module,name,ns", CORE)
def test_unlisted_stdlib_and_numpy_names_are_critical(tmp_path, module, name, ns):
    (hit,) = analyze(tmp_path, sg.global_call(module, name, protocol=2))
    assert (hit.kind, hit.severity, hit.evidence["namespace"]) == ("unlisted_core_import", Severity.CRITICAL, ns)


OUTSIDE = [("sympy.utilities.lambdify", "lambdify"), ("torch.nn.modules.linear", "Linear"),
           ("sklearn.tree._tree", "Tree"), ("transformers.training_args", "TrainingArguments")]


@pytest.mark.parametrize("module,name", OUTSIDE)
def test_third_party_and_torch_names_stay_unknown_import(tmp_path, module, name):
    (hit,) = analyze(tmp_path, sg.global_call(module, name, protocol=2))
    assert (hit.kind, hit.severity) == ("unknown_import", Severity.SUSPICIOUS)


LISTED = [("collections", "OrderedDict"), ("argparse", "Namespace"), ("pathlib", "PosixPath"),
          ("_codecs", "encode"), ("copyreg", "_reconstructor"), ("typing", "Optional"),
          ("numpy.core.numeric", "_frombuffer"), ("numpy", "float64"), ("re", "_compile")]


@pytest.mark.parametrize("module,name", LISTED)
def test_documented_data_classes_are_allowlisted(tmp_path, module, name):
    assert analyze(tmp_path, sg.global_call(module, name, protocol=2)) == []


def test_denied_names_stay_dangerous_not_unlisted(tmp_path):
    (hit,) = analyze(tmp_path, sg.global_call("pathlib", "PosixPath.write_text", protocol=4))
    assert hit.kind == "dangerous_import"


def test_every_allowlist_entry_still_has_a_source():
    allow = load_allowlist()
    assert allow.core_namespace("os.path") == "stdlib" and allow.core_namespace("numpy.core") == "numpy"
    assert allow.core_namespace("torch.nn") is None and allow.core_namespace("sympy") is None


def test_missing_namespace_file_fails_closed(tmp_path):
    from modgate.static import allowlist
    (tmp_path / "allowlists").mkdir()
    (tmp_path / "allowlists" / "x.json").write_text(json.dumps({"exact": {"a.b": "src"}}))
    with pytest.raises(FileNotFoundError):
        allowlist.load(tmp_path / "allowlists")


# --- gate unchanged, detector flag ---------------------------------------------------------------------------------

def staged(*extra):
    done = ("static", Signal("modgate.static@1", Severity.INFO, "", "stage_complete",
                             {"analyzers": {a: "1" for a in POLICY.required_analyzers}}))
    return [done, ("static", Signal("opcode@2", Severity.INFO, "m.pkl", "scanned", {})),
            ("observe", Signal("sandbox@1", Severity.INFO, "m.pkl", "observed", {})), *extra]


UNLISTED = ("static", Signal("opcode@2", Severity.CRITICAL, "m.pkl", "unlisted_core_import",
                             {"module": "sched", "name": "scheduler", "namespace": "stdlib"}))


def test_namespace_rule_is_off_in_every_row_of_the_detector_unless_switched_on():
    def with_rule(flag):
        return replace(POLICY, detector=POLICY.detector.with_namespace_rule(flag))

    off = evaluate_detector([FILE], staged(UNLISTED), with_rule(False))
    on = evaluate_detector([FILE], staged(UNLISTED), with_rule(True))
    assert not off.alarm and off.column("unlisted_core_import")
    assert on.alarm and on.static_alarm and not on.dynamic_alarm
    assert "sched.scheduler" in on.files[0].reasons[0]


def test_gate_treats_unlisted_core_import_like_any_suspicious_finding():
    sandbox_done = ("sandbox", Signal("sandbox@1", Severity.INFO, "m.pkl", "stage_complete", {}))
    d = evaluate([FILE], staged(UNLISTED, sandbox_done), [], POLICY)
    assert not d.files[0].block_hash          # no reject authority: nothing blocks the hash on its own account


def test_resource_limit_is_a_column_not_an_alarm():
    trace_limit = ("observe", Signal("sandbox@1", Severity.ERROR, "m.pkl", "trace_limit", {"reason": "log larger"}))
    r = evaluate_detector([FILE], staged(trace_limit), POLICY)
    assert not r.alarm and r.column("resource_limit") and r.column("error")


def test_guest_memoryerror_is_a_resource_limit_too():
    oom = ("observe", Signal("sandbox@1", Severity.SUSPICIOUS, "m.pkl", "load_failed", {"kind": "out_of_memory"}))
    r = evaluate_detector([FILE], staged(oom), POLICY)
    assert r.column("resource_limit") and r.column("load_failed") and not r.alarm


@pytest.mark.parametrize("code", [137, -9])
def test_sigkill_without_report_is_resource_limit_not_a_bare_no_report(code):
    (s,) = report_signals({"exit_code": code, "stderr_tail": ""}, None, "m.pkl", "observe")
    assert (s.kind, s.severity) == ("resource_limit", Severity.ERROR)
    assert "not proof" in s.evidence["message"]


def test_other_missing_reports_stay_no_report():
    (s,) = report_signals({"exit_code": 1, "stderr_tail": ""}, None, "m.pkl", "observe")
    assert s.kind == "no_report"
    assert trace_limit_signal({"outputs": {}}, "m.pkl") is None


# --- model level ---------------------------------------------------------------------------------------------------

def obs(pos, det=None, cov=True, ms=10):
    return Observation(positive=pos, detected=pos if det is None else det, covered=cov, ms=ms, outcome="x")


def test_model_is_positive_when_any_file_is_and_malicious_when_any_file_is():
    pairs = model_level([("a", "benign", obs(False)), ("a", "malicious", obs(True)), ("b", "benign", obs(False)),
                         ("b", "benign", obs(True)), ("c", "malicious", obs(False))])
    assert [(lab, o.positive) for lab, o in pairs] == [("malicious", True), ("benign", True), ("malicious", False)]
    assert all(o.ms >= 10 for _, o in pairs)


def test_model_covered_only_if_every_file_is():
    ((_, o),) = model_level([("a", "benign", obs(False)), ("a", "benign", obs(False, cov=False))])
    assert not o.covered and o.ms == 20
