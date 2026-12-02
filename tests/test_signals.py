from conftest import make_pickle

from modgate.intake import intake
from modgate.signals import Severity, Signal, load, record


def _intake(gate, tmp_path):
    store, reg, audit = gate
    return intake(store, reg, audit, make_pickle(tmp_path / "m.pkl")).id


def test_record_and_load_roundtrip(gate, tmp_path):
    _, reg, _ = gate
    iid = _intake(gate, tmp_path)
    s = Signal("tool@1", Severity.CRITICAL, "m.pkl", "dangerous_import", {"module": "os", "n": [1, 2]})
    record(reg, iid, "static", [s, Signal("tool@1", Severity.INFO, "m.pkl", "scanned")])
    got = load(reg, iid)
    assert [g.severity for g in got] == [Severity.CRITICAL, Severity.INFO]
    assert got[0] == s and got[0].evidence == {"module": "os", "n": [1, 2]}


def test_record_same_stage_twice_replaces(gate, tmp_path):
    _, reg, _ = gate
    iid = _intake(gate, tmp_path)
    record(reg, iid, "static", [Signal("a@1", Severity.ERROR, "m.pkl", "scan_error")])
    record(reg, iid, "static", [Signal("a@1", Severity.INFO, "m.pkl", "scanned")])
    got = load(reg, iid, "static")
    assert [g.kind for g in got] == ["scanned"]


def test_other_stages_are_untouched(gate, tmp_path):
    _, reg, _ = gate
    iid = _intake(gate, tmp_path)
    record(reg, iid, "sandbox", [Signal("sb@1", Severity.SUSPICIOUS, "m.pkl", "net_attempt")])
    record(reg, iid, "static", [Signal("a@1", Severity.INFO, "m.pkl", "scanned")])
    record(reg, iid, "static", [])
    assert [g.kind for g in load(reg, iid)] == ["net_attempt"]
    assert load(reg, iid, "static") == []
