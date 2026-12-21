"""The "detector" profile of policy.json (v2): alarm = resolved opcode dangerous_import (not a code-object
constructor) or CRITICAL observe behaviour; everything else is reported in separate columns and never alarms."""
from __future__ import annotations

import json

import pytest

from modgate.decide import PolicyError, evaluate, evaluate_detector, load_policy
from modgate.decide.policy import DEFAULT_PATH
from modgate.signals import Severity, Signal

POLICY = load_policy()
FILE = {"path": "m.pkl", "format": "pickle", "risk": "high"}
CT = Severity


def sig(source, sev, kind, **ev):
    return Signal(source, sev, "m.pkl", kind, ev)


def complete():
    return ("static", Signal("modgate.static@1", CT.INFO, "", "stage_complete", {"analyzers": {
        a: "1" for a in POLICY.required_analyzers}}))


def scanned(source="opcode@1"):
    return ("static", sig(source, CT.INFO, "scanned"))


def observed():
    return ("observe", sig("sandbox@1", CT.INFO, "observed"))


def base():
    return [complete(), scanned(), observed()]


def run(*extra, files=(FILE,)):
    return evaluate_detector(list(files), base() + list(extra), POLICY)


def test_the_policy_is_v2_and_the_gate_profile_is_unchanged():
    frozen = json.loads(DEFAULT_PATH.read_text(encoding="utf-8"))["frozen"]
    assert (POLICY.version, frozen) in {("2-dev", False), ("2", True)} and POLICY.detector is not None
    assert POLICY.mode == "full" and POLICY.dynamic_suspicious == "REJECT" and POLICY.use_observe is False
    assert POLICY.critical_rejects["opcode"] == frozenset({"dangerous_import"})
    assert POLICY.critical_rejects["sandbox"] == "*" and POLICY.critical_rejects["picklescan"] == frozenset()
    assert POLICY.detector.observe_formats == ("pickle", "pytorch_zip")


def test_resolved_dangerous_import_alarms_statically():
    r = run(("static", sig("opcode@1", CT.CRITICAL, "dangerous_import", module="os", name="system")))
    assert r.alarm and r.static_alarm and not r.dynamic_alarm
    assert "os.system" in r.files[0].reasons[0]


def test_observe_critical_behaviour_alarms_dynamically():
    r = run(("observe", sig("sandbox@1", CT.CRITICAL, "exec", message="exec /bin/sh")))
    assert r.alarm and r.dynamic_alarm and not r.static_alarm


@pytest.mark.parametrize("module,name", [("cloudpickle.cloudpickle", "_make_function"),
                                         ("cloudpickle.cloudpickle", "subimport"), ("dill._dill", "_create_function"),
                                         ("dill", "loads")])
def test_code_object_constructors_never_alarm_but_are_reported(module, name):
    r = run(("static", sig("opcode@1", CT.CRITICAL, "dangerous_import", module=module, name=name)))
    assert not r.alarm and r.column("code_object")


def test_a_real_payload_next_to_cloudpickle_still_alarms():
    r = run(("static", sig("opcode@1", CT.CRITICAL, "dangerous_import", module="cloudpickle.cloudpickle",
                           name="_make_function")),
            ("static", sig("opcode@1", CT.CRITICAL, "dangerous_import", module="builtins", name="eval")))
    assert r.alarm and r.static_alarm and r.column("code_object")


def test_external_critical_error_load_failed_and_coverage_are_columns_not_alarms():
    r = run(("static", sig("picklescan@1.0.5", CT.CRITICAL, "dangerous_global")),
            ("static", sig("fickling@0.1", CT.CRITICAL, "fickling_finding")),
            ("static", sig("modelaudit@1", CT.ERROR, "scan_error")),
            ("observe", sig("sandbox@1", CT.SUSPICIOUS, "load_failed", blocked_global="x.Y")),
            ("observe", sig("sandbox@1", CT.ERROR, "timeout")))
    assert not r.alarm
    for col in ("external_critical", "error", "load_failed"):
        assert r.column(col), col
    assert not r.column("coverage_missing") and not r.column("code_object")
    gate = evaluate([{**FILE}], base() + [("static", sig("modelaudit@1", CT.ERROR, "scan_error"))], [], POLICY)
    assert gate.verdict.value == "REJECT"          # the gate refuses on the very ERROR the detector only reports


def test_missing_coverage_is_a_column_and_never_a_clean_or_alarm_claim():
    r = evaluate_detector([FILE], [complete(), scanned("picklescan@1.0.5")], POLICY)
    assert not r.alarm
    assert r.files[0].columns["coverage_missing"] == ["not analysed by opcode", "observe run did not complete"]
    r2 = evaluate_detector([FILE], [], POLICY)
    assert "static stage did not complete" in r2.files[0].columns["coverage_missing"]


def test_observe_is_only_expected_for_the_observe_formats():
    zipf = {"path": "m.pkl", "format": "zip", "risk": "unknown"}
    r = evaluate_detector([zipf], [complete(), scanned()], POLICY)
    assert not r.column("coverage_missing")
    safe = {"path": "m.safetensors", "format": "safetensors", "risk": "low"}
    assert not evaluate_detector([safe], [complete()], POLICY).column("coverage_missing")


def test_static_signals_of_other_files_do_not_leak_between_files():
    other = {"path": "o.pkl", "format": "pickle", "risk": "high"}
    bad = Signal("opcode@1", CT.CRITICAL, "o.pkl", "dangerous_import", {"module": "os", "name": "system"})
    r = evaluate_detector([FILE, other], base() + [("static", bad)], POLICY)
    assert [f.alarm for f in r.files] == [False, True] and r.alarm


def test_detector_profile_in_a_policy_is_validated(tmp_path):
    d = json.loads(open(load_policy.__globals__["DEFAULT_PATH"]).read())
    d["detector"]["observe_formats"] = []
    bad = tmp_path / "p.json"
    bad.write_text(json.dumps(d))
    with pytest.raises(PolicyError):
        load_policy(bad)
    del d["detector"]["static_alarm"]
    bad.write_text(json.dumps(d))
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_a_policy_without_a_detector_profile_cannot_evaluate_one(tmp_path):
    d = json.loads(open(load_policy.__globals__["DEFAULT_PATH"]).read())
    del d["detector"]
    p = tmp_path / "p.json"
    p.write_text(json.dumps(d))
    assert load_policy(p).detector is None
    with pytest.raises(ValueError):
        evaluate_detector([FILE], base(), load_policy(p))
