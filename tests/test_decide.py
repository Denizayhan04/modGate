"""Decision stage. External tools are replaced by fakes; the opcode analyzer is the real one.

Synthetic canary samples only; nothing is ever deserialized.
"""
import json

import pytest
from conftest import make_pickle, make_safetensors
from samplegen import write_canary_pickle

from modgate import signals
from modgate.cli import main
from modgate.decide import DecisionStateError, PolicyError, Verdict, decide, evaluate, load_policy
from modgate.intake import intake
from modgate.registry import Status
from modgate.signals import Severity, Signal
from modgate.static.opcode import OpcodeAnalyzer
from modgate.static.runner import scan

EXTERNAL = ("picklescan", "modelscan", "fickling", "modelaudit")


class Fake:
    """Stands in for an external tool: completes, plus the findings it was given."""

    def __init__(self, name, *findings):
        self.name, self.findings = name, findings

    def version(self):
        return "0"

    def analyze(self, path, *, rel=None, fmt=None):
        source = f"{self.name}@0"
        out = [Signal(source, sev, rel, kind, {}) for sev, kind in self.findings]
        return out + [Signal(source, Severity.INFO, rel, "scanned", {})]


def analyzers(**findings):
    return [Fake(n, *findings.get(n, ())) for n in EXTERNAL] + [OpcodeAnalyzer()]


def scanned(gate, path, **findings):
    store, reg, audit = gate
    iid = intake(store, reg, audit, path).id
    scan(store, reg, audit, iid, analyzers=analyzers(**findings))
    return iid


def add_dynamic(gate, iid, *findings, observed=True, complete=True):
    """What the future sandbox stage records."""
    _, reg, _ = gate
    out = []
    for f in reg.files(iid):
        if observed:
            out.append(Signal("sandbox@0", Severity.INFO, f["path"], "observed", {}))
        out += [Signal("sandbox@0", sev, f["path"], kind, {}) for sev, kind in findings]
    if complete:
        out.append(Signal("sandbox@0", Severity.INFO, "", "stage_complete", {}))
    signals.record(reg, iid, "sandbox", out)


def canary(tmp_path, name="evil.pkl"):
    return write_canary_pickle(tmp_path / name, b"\x80\x02cos\nsystem\n(S'echo MODGATE_CANARY'\ntR.")


def run(gate, iid, **policy):
    store, reg, audit = gate
    return decide(store, reg, audit, iid, policy=load_policy(**policy))


def status(gate, iid):
    return gate[1].get(iid)["status"]


def test_external_critical_with_clean_opcode_needs_dynamic(gate, tmp_path):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"),
                  picklescan=[(Severity.CRITICAL, "dangerous_import")],
                  modelaudit=[(Severity.CRITICAL, "dangerous_import")])
    d = run(gate, iid)
    assert d.verdict is Verdict.NEEDS_DYNAMIC and status(gate, iid) == "SCANNING"
    assert not d.files[0].block_hash
    raw = [s for s in signals.load(gate[1], iid) if s.source == "picklescan@0" and s.kind == "dangerous_import"]
    assert raw[0].severity is Severity.CRITICAL          # only the interpretation is lowered


def test_opcode_dangerous_import_is_rejected(gate, tmp_path):
    iid = scanned(gate, canary(tmp_path))
    d = run(gate, iid)
    assert d.verdict is Verdict.REJECT and d.files[0].block_hash
    assert status(gate, iid) == "REJECTED"
    assert gate[2].verify() == []


@pytest.mark.parametrize("name", ["picklescan", "opcode"])
def test_error_from_any_source_rejects_without_blocking(gate, tmp_path, name):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    _, reg, _ = gate
    extra = Signal(f"{name}@0", Severity.ERROR, "m.pkl", "scan_error", {"reason": "timeout"})
    signals.record(reg, iid, "static", signals.load(reg, iid, "static") + [extra])
    d = run(gate, iid)
    assert d.verdict is Verdict.REJECT and not d.files[0].block_hash
    store, reg, audit = gate
    assert intake(store, reg, audit, tmp_path / "m.pkl").status == "QUARANTINED"


@pytest.mark.parametrize("findings", [{}, {"fickling": [(Severity.SUSPICIOUS, "x")]}], ids=["clean", "suspicious"])
def test_pickle_is_never_released_without_dynamic_analysis(gate, tmp_path, findings):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"), **findings)
    assert run(gate, iid).verdict is Verdict.NEEDS_DYNAMIC
    assert run(gate, iid).verdict is Verdict.NEEDS_DYNAMIC          # can be repeated
    assert len(gate[1].query("SELECT * FROM decisions")) == 1


@pytest.mark.parametrize("findings,verdict,new_status", [
    ((), Verdict.CONVERT_ONLY, "CONVERTING"),
    (((Severity.CRITICAL, "network_connect"),), Verdict.REJECT, "REJECTED"),
    (((Severity.SUSPICIOUS, "file_read"),), Verdict.REJECT, "REJECTED"),
    (((Severity.ERROR, "timeout"),), Verdict.REJECT, "REJECTED"),
], ids=["clean", "critical", "suspicious", "error"])
def test_dynamic_result(gate, tmp_path, findings, verdict, new_status):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    add_dynamic(gate, iid, *findings)
    assert run(gate, iid).verdict is verdict
    assert status(gate, iid) == new_status


@pytest.mark.parametrize("kwargs", [{"observed": False}, {"complete": False}])
def test_incomplete_dynamic_analysis_is_rejected(gate, tmp_path, kwargs):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    add_dynamic(gate, iid, **kwargs)
    assert run(gate, iid).verdict is Verdict.REJECT


@pytest.mark.parametrize("choice", ["REJECT", "CONVERT_ONLY"])
def test_static_only_mode(gate, tmp_path, choice):
    store, reg, audit = gate
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    add_dynamic(gate, iid, (Severity.CRITICAL, "network_connect"))     # ignored in this mode
    policy = load_policy(mode="static_only", static_only_needs_dynamic=choice)
    d = evaluate(reg.files(iid), signals.load_with_stage(reg, iid), [], policy)
    assert d.verdict.value == choice and d.mode == "static_only"


def test_safetensors_is_accepted(gate, tmp_path):
    iid = scanned(gate, make_safetensors(tmp_path / "m.safetensors"))
    assert run(gate, iid).verdict is Verdict.ACCEPT
    assert status(gate, iid) == "SIGNING"


def test_safetensors_with_trailing_bytes_is_rejected(gate, tmp_path):
    iid = scanned(gate, make_safetensors(tmp_path / "m.safetensors", trailing=b"x" * 8))
    assert run(gate, iid).verdict is Verdict.REJECT


@pytest.mark.parametrize("drop", ["stage_complete", "scanned"])
def test_missing_coverage_is_rejected(gate, tmp_path, drop):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    _, reg, _ = gate
    kept = [s for s in signals.load(reg, iid, "static")
            if not (s.kind == drop and (drop == "stage_complete" or s.source.startswith("opcode@")))]
    signals.record(reg, iid, "static", kept)
    assert run(gate, iid).verdict is Verdict.REJECT


def test_missing_analyzer_is_rejected(gate, tmp_path):
    store, reg, audit = gate
    iid = intake(store, reg, audit, make_pickle(tmp_path / "m.pkl")).id
    scan(store, reg, audit, iid, analyzers=[OpcodeAnalyzer()])
    d = run(gate, iid)
    assert d.verdict is Verdict.REJECT and "analyzers did not run" in d.reasons[0]


def test_critical_from_an_unknown_source_is_rejected(gate, tmp_path):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    _, reg, _ = gate
    extra = Signal("newtool@1", Severity.CRITICAL, "m.pkl", "dangerous_import", {})
    signals.record(reg, iid, "static", signals.load(reg, iid, "static") + [extra])
    d = run(gate, iid)
    assert d.verdict is Verdict.REJECT and not d.files[0].block_hash


def test_tampered_quarantine_is_rejected_without_blocking(gate, tmp_path):
    iid = scanned(gate, canary(tmp_path))
    store = gate[0]
    target = store.files_dir(iid) / "evil.pkl"
    target.chmod(0o644)
    target.write_bytes(b"changed")
    d = run(gate, iid)
    assert d.verdict is Verdict.REJECT and not d.files[0].block_hash


def test_blocked_hash_does_not_spread_to_innocent_files(gate, tmp_path):
    store, reg, audit = gate

    def bundle(name, *files):
        d = tmp_path / name
        d.mkdir()
        (d / "config.json").write_text('{"model_type": "bert"}')
        for make in files:
            make(d)
        return d

    first = scanned(gate, bundle("bad", lambda d: canary(d)))
    assert run(gate, first).verdict is Verdict.REJECT
    clean = bundle("clean", lambda d: make_safetensors(d / "model.safetensors"))
    assert intake(store, reg, audit, clean).status == "QUARANTINED"
    # the malicious file itself stays blocked, and that rejection blocks nothing new
    again = bundle("again", lambda d: canary(d, "renamed.pkl"), lambda d: (d / "notes.txt").write_text("new"))
    assert intake(store, reg, audit, again).status == "REJECTED"
    (tmp_path / "notes.txt").write_text("new")
    assert intake(store, reg, audit, tmp_path / "notes.txt").status == "QUARANTINED"


def test_older_store_keeps_blocking_rejected_files(gate, tmp_path):
    store, reg, audit = gate
    iid = intake(store, reg, audit, make_pickle(tmp_path / "m.pkl")).id
    reg.set_status(iid, Status.REJECTED, "someone", "manual")
    reg._conn.execute("DROP TABLE blocked_files")
    reg.close()
    reg.__init__(store.db)
    assert intake(store, reg, audit, tmp_path / "m.pkl").status == "REJECTED"


def test_decide_needs_a_scanned_intake(gate, tmp_path):
    store, reg, audit = gate
    iid = intake(store, reg, audit, make_pickle(tmp_path / "m.pkl")).id
    with pytest.raises(DecisionStateError):
        run(gate, iid)
    with pytest.raises(DecisionStateError):
        run(gate, "nope")


def test_malformed_policy_is_an_error(tmp_path):
    bad = tmp_path / "policy.json"
    bad.write_text(json.dumps({"version": "1"}))
    with pytest.raises(PolicyError):
        load_policy(bad)
    with pytest.raises(PolicyError):
        load_policy(mode="lenient")


def test_cli_exit_codes(gate, tmp_path, capsys):
    store = str(gate[0].root)
    assert main(["--store", store, "decide", scanned(gate, make_pickle(tmp_path / "m.pkl"))]) == 5
    assert main(["--store", store, "decide", scanned(gate, canary(tmp_path))]) == 3
    assert "REJECT" in capsys.readouterr().out


# --- observe stage: recorded, but only counted when the policy says so -------------------------------

def add_observe(gate, iid, *findings, observed=True, complete=True):
    _, reg, _ = gate
    out = []
    for f in reg.files(iid):
        if observed:
            out.append(Signal("sandbox@0", Severity.INFO, f["path"], "observed", {}))
        out += [Signal("sandbox@0", sev, f["path"], kind, {}) for sev, kind in findings]
    if complete:
        out.append(Signal("sandbox@0", Severity.INFO, "", "stage_complete", {}))
    signals.record(reg, iid, "observe", out)


def test_observe_is_off_by_default_and_changes_nothing(tmp_path, gate):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    add_dynamic(gate, iid)
    add_observe(gate, iid, (Severity.CRITICAL, "exec"), (Severity.ERROR, "timeout"), complete=False)
    assert load_policy().use_observe is False
    assert run(gate, iid).verdict is Verdict.CONVERT_ONLY


def test_observe_critical_rejects_when_enabled(tmp_path, gate):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    add_dynamic(gate, iid)
    add_observe(gate, iid, (Severity.CRITICAL, "exec"))
    d = run(gate, iid, use_observe=True)
    assert d.verdict is Verdict.REJECT and d.files[0].block_hash


def test_enabled_observe_is_a_required_stage(tmp_path, gate):
    _, reg, _ = gate
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    policy = load_policy(use_observe=True)

    def verdict():                      # evaluate() is pure; decide() would move the intake
        return evaluate(reg.files(iid), signals.load_with_stage(reg, iid), [], policy).verdict

    add_dynamic(gate, iid)
    assert verdict() is Verdict.NEEDS_DYNAMIC                      # observe not run yet
    add_observe(gate, iid, complete=False)
    assert verdict() is Verdict.REJECT                             # incomplete
    add_observe(gate, iid)
    assert verdict() is Verdict.CONVERT_ONLY                       # both clean


def test_enabled_observe_alone_never_gives_convert_only(tmp_path, gate):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    add_observe(gate, iid)
    assert run(gate, iid, use_observe=True).verdict is Verdict.NEEDS_DYNAMIC


def test_enabled_observe_suspicious_follows_dynamic_suspicious(tmp_path, gate):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    add_dynamic(gate, iid)
    add_observe(gate, iid, (Severity.SUSPICIOUS, "load_failed"))
    assert run(gate, iid, use_observe=True).verdict is Verdict.REJECT


def test_use_observe_must_be_boolean(tmp_path):
    import json

    from modgate.decide import PolicyError
    from modgate.decide.policy import DEFAULT_PATH
    bad = json.loads(DEFAULT_PATH.read_text())
    bad["use_observe"] = "yes"
    path = tmp_path / "p.json"
    path.write_text(json.dumps(bad))
    with pytest.raises(PolicyError):
        load_policy(path)


# --- protocol 0 canary disguised as a text file must go through the scan, never ACCEPT ---------------------

@pytest.mark.parametrize("name", ["config.json", "vocab.txt", "README.md"])
def test_disguised_protocol0_canary_is_rejected_not_accepted(tmp_path, gate, name):
    path = write_canary_pickle(tmp_path / name, b"cos\nsystem\n(S'echo MODGATE_CANARY'\ntR.")
    iid = scanned(gate, path)
    store, reg, audit = gate
    assert reg.files(iid)[0]["format"] == "pickle"
    d = decide(store, reg, audit, iid, policy=load_policy())
    assert d.verdict is Verdict.REJECT and d.files[0].block_hash


def test_harmless_json_is_still_accepted(tmp_path, gate):
    path = tmp_path / "config.json"
    path.write_text('{"model_type": "bert"}')
    iid = scanned(gate, path)
    store, reg, audit = gate
    assert decide(store, reg, audit, iid, policy=load_policy()).verdict is Verdict.ACCEPT
