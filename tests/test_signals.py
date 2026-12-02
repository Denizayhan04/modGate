from conftest import make_pickle

from modgate.intake import intake
from modgate.signals import Severity, Signal, load, raw_path, record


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


def _hit(module, name, pos, severity=Severity.CRITICAL, file="m.pkl"):
    return Signal("t@1", severity, file, "issue",
                  {"details": {"module": module, "name": name, "opcode_position": pos}})


def test_repeats_collapse_with_count_and_first_locations(gate, tmp_path):
    _, reg, _ = gate
    iid = _intake(gate, tmp_path)
    raw = [_hit("os", "system", i) for i in range(20)] + [_hit("os", "popen", 99)]
    stored = record(reg, iid, "static", raw)
    got = load(reg, iid)
    assert stored == got and len(got) == 2
    assert got[0].evidence["count"] == 20
    assert got[0].evidence["locations"] == [f"pos {i}" for i in range(5)]
    assert "count" not in got[1].evidence
    assert len(raw_path(reg, iid, "static").read_text().splitlines()) == 21


def test_merge_never_crosses_severity_file_or_description(gate, tmp_path):
    _, reg, _ = gate
    iid = _intake(gate, tmp_path)
    nameless = [Signal("t@1", Severity.ERROR, "m.pkl", "scan_error", {"reason": r}) for r in ("a", "b", "a")]
    raw = [_hit("os", "system", 1), _hit("os", "system", 2, Severity.SUSPICIOUS),
           _hit("os", "system", 3, file="n.pkl"), *nameless]
    got = record(reg, iid, "static", raw)
    assert len(got) == 5
    assert [g.evidence.get("count") for g in got if g.kind == "scan_error"] == [2, None]
