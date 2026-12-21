import json
import os
import stat

import pytest
from conftest import make_pickle, make_safetensors, make_torch_zip

from modgate import signals
from modgate.cli import main
from modgate.formats import Format
from modgate.intake import IntakeError, intake, verify
from modgate.registry import Status
from modgate.signals import Severity, Signal
from modgate.static.picklescan import PickleScanScanner
from modgate.static.runner import ScanStateError, scan


class FakeAnalyzer:
    """In-process stand-in for a wrapper: records calls, emits canned signals."""

    formats = frozenset(f.value for f in Format)

    def __init__(self, name="fake", severity=Severity.INFO, kind="scanned", raises=None):
        self.name, self.severity, self.kind, self.raises = name, severity, kind, raises
        self.calls: list[tuple[str, str]] = []
        self.seen: list[tuple[str, bytes]] = []

    def version(self):
        return "1.0"

    def analyze(self, path, *, rel=None, fmt=None):
        self.calls.append((rel, fmt))
        self.seen.append((path.name, path.read_bytes()))
        if self.raises:
            raise self.raises
        return [Signal(f"{self.name}@1.0", self.severity, rel, self.kind, {"duration_ms": 1})]


def _make(gate, tmp_path, files):
    store, reg, audit = gate
    d = tmp_path / "model"
    d.mkdir()
    for name, writer in files.items():
        writer(d / name)
    return intake(store, reg, audit, d).id


def test_happy_path_records_signals_and_leaves_scanning(gate, tmp_path):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle, "ok.safetensors": make_safetensors})
    a = FakeAnalyzer()
    res = scan(store, reg, audit, iid, analyzers=[a])

    assert res.verified
    assert reg.get(iid)["status"] == "SCANNING"
    assert a.calls == [("w.pkl", "pickle")]            # safetensors never reaches an analyzer
    got = signals.load(reg, iid, "static")
    kinds = {(s.file, s.kind) for s in got}
    assert ("ok.safetensors", "skipped_safe_format") in kinds
    assert ("w.pkl", "scanned") in kinds and ("", "stage_complete") in kinds
    stage = next(s for s in got if s.kind == "stage_complete")
    assert "duration_ms" in stage.evidence and stage.evidence["analyzers"] == {"fake": "1.0"}
    assert audit.verify() == []
    events = [json.loads(line)["event"] for line in store.audit.read_text().splitlines()]
    assert events[-2:] == ["status", "scan"]


def test_torch_zip_and_unknown_formats_get_all_analyzers(gate, tmp_path):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"m.pt": make_torch_zip, "blob.dat": lambda p: p.write_bytes(b"\x01\x02\x03")})
    a = FakeAnalyzer()
    scan(store, reg, audit, iid, analyzers=[a])
    assert dict(a.calls) == {"blob.dat": "unknown", "m.pt": "pytorch_zip"}


def test_scan_twice_is_idempotent(gate, tmp_path):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    a = FakeAnalyzer(severity=Severity.SUSPICIOUS, kind="odd")
    scan(store, reg, audit, iid, analyzers=[a])
    first = [(s.file, s.kind) for s in signals.load(reg, iid)]
    scan(store, reg, audit, iid, analyzers=[a])
    assert [(s.file, s.kind) for s in signals.load(reg, iid)] == first
    assert reg.get(iid)["status"] == "SCANNING"
    assert len(reg.history(iid)) == 2  # QUARANTINED, SCANNING: no duplicate transition
    assert audit.verify() == []


def test_verify_failure_stops_scan_and_hides_files_from_analyzers(gate, tmp_path):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle, "ok.safetensors": make_safetensors})
    target = store.files_dir(iid) / "w.pkl"
    os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
    target.write_bytes(b"tampered")
    a = FakeAnalyzer()
    res = scan(store, reg, audit, iid, analyzers=[a])

    assert not res.verified and a.calls == []
    got = signals.load(reg, iid, "static")
    assert got and all(s.severity is Severity.ERROR and s.kind == "verify_failed" for s in got)
    assert {s.file for s in got} == {"w.pkl"}
    assert reg.get(iid)["status"] == "QUARANTINED"   # never moved to SCANNING
    assert audit.verify() == []


@pytest.mark.parametrize("final", ["REJECTED", "RELEASED"])
def test_scan_refuses_non_scannable_states(gate, tmp_path, final):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    path = {"REJECTED": [Status.REJECTED],
            "RELEASED": [Status.SCANNING, Status.SIGNING, Status.RELEASED]}[final]
    for st in path:
        reg.set_status(iid, st, "test")
    a = FakeAnalyzer()
    with pytest.raises(ScanStateError, match=final):
        scan(store, reg, audit, iid, analyzers=[a])
    assert a.calls == [] and signals.load(reg, iid) == []
    assert reg.get(iid)["status"] == final


@pytest.mark.parametrize("mid", ["CONVERTING", "SIGNING"])
def test_scan_refuses_later_pipeline_states(gate, tmp_path, mid):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    reg.set_status(iid, Status.SCANNING, "t")
    reg.set_status(iid, Status[mid], "t")
    with pytest.raises(ScanStateError):
        scan(store, reg, audit, iid, analyzers=[FakeAnalyzer()])


def test_scan_unknown_intake(gate):
    store, reg, audit = gate
    with pytest.raises(IntakeError):
        scan(store, reg, audit, "nope", analyzers=[])


def test_scan_can_rerun_from_scanning(gate, tmp_path):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    reg.set_status(iid, Status.SCANNING, "t")
    res = scan(store, reg, audit, iid, analyzers=[FakeAnalyzer()])
    assert res.verified


def test_analyzer_exception_becomes_error_signal(gate, tmp_path):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    bad = FakeAnalyzer(name="bad", raises=RuntimeError("kaboom"))
    res = scan(store, reg, audit, iid, analyzers=[bad, FakeAnalyzer()])
    errs = [s for s in res.signals if s.severity is Severity.ERROR]
    assert len(errs) == 1 and errs[0].evidence["reason"] == "analyzer_raised"
    assert any(s.kind == "scanned" for s in res.signals)  # other analyzers still ran


def test_missing_scanner_venv_yields_error_for_the_file(gate, tmp_path):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    missing = PickleScanScanner(venv_root=tmp_path / "deleted-venvs")
    res = scan(store, reg, audit, iid, analyzers=[missing])
    errs = [s for s in res.signals if s.severity is Severity.ERROR]
    assert [(s.file, s.kind) for s in errs] == [("w.pkl", "scan_error"), ("w.pkl", "no_coverage")]
    assert errs[0].evidence["reason"] == "scanner_not_installed"
    assert reg.get(iid)["status"] == "SCANNING"


# --- name normalization -------------------------------------------------------------------

@pytest.mark.parametrize("normalize", [True, False])
def test_normalization_renames_by_detected_format(gate, tmp_path, normalize):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"model.safetensors": make_pickle, "weights.bin": make_torch_zip})
    originals = {f["path"]: (store.files_dir(iid) / f["path"]).read_bytes() for f in reg.files(iid)}
    a = FakeAnalyzer()
    res = scan(store, reg, audit, iid, analyzers=[a], normalize=normalize)

    names = ("model.pkl", "weights.pt") if normalize else ("model.safetensors", "weights.bin")
    assert [n for n, _ in a.seen] == list(names)
    assert [b for _, b in a.seen] == [originals["model.safetensors"], originals["weights.bin"]]
    ev = {s.file: s.evidence for s in res.signals if s.source == "fake@1.0"}
    assert ev["model.safetensors"]["original_path"] == "model.safetensors"
    assert ev["model.safetensors"]["scanned_path"] == names[0]
    assert ev["weights.bin"]["scanned_path"] == names[1]
    assert ev["weights.bin"]["normalized"] is normalize
    assert next(s for s in res.signals if s.kind == "stage_complete").evidence["normalize"] is normalize
    assert verify(store, reg, iid) == []   # quarantined copy untouched


def test_cli_no_normalize_flag(gate, tmp_path, monkeypatch):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    a = FakeAnalyzer()
    monkeypatch.setattr("modgate.static.runner.default_analyzers", lambda: [a])
    for flags, expected in (([], True), (["--no-normalize"], False)):
        assert main(["--store", str(store.root), "scan", iid, *flags]) == 0
        stage = next(s for s in signals.load(reg, iid) if s.kind == "stage_complete")
        assert stage.evidence["normalize"] is expected


# --- post-scan verification ---------------------------------------------------------------

class TamperingAnalyzer(FakeAnalyzer):
    """Stands in for a compromised scanner: rewrites the file it was handed."""

    def analyze(self, path, *, rel=None, fmt=None):
        found = super().analyze(path, rel=rel, fmt=fmt)
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        path.write_bytes(b"tampered during scan")
        return found


@pytest.mark.parametrize("normalize", [True, False])
def test_tampering_during_scan_is_detected(gate, tmp_path, normalize):
    store, reg, audit = gate
    # a disguised pickle: with normalization the analyzer gets a hardlink, not the original path
    iid = _make(gate, tmp_path, {"model.safetensors": make_pickle, "ok.json": lambda p: p.write_text("{}")})
    res = scan(store, reg, audit, iid, analyzers=[TamperingAnalyzer()], normalize=normalize)

    assert res.verified and res.tampered
    got = [s for s in signals.load(reg, iid, "static") if s.kind == "post_scan_tamper"]
    assert [(s.file, s.severity) for s in got] == [("model.safetensors", Severity.ERROR)]
    assert "sha256 mismatch" in got[0].evidence["problem"]
    assert audit.verify() == []
    last = json.loads(store.audit.read_text().splitlines()[-1])
    assert last["data"]["ok"] is False and last["data"]["post_scan_problems"]


def test_clean_scan_has_no_tamper_signal(gate, tmp_path):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    res = scan(store, reg, audit, iid, analyzers=[FakeAnalyzer()])
    assert not res.tampered and not any(s.kind == "post_scan_tamper" for s in res.signals)


def test_cli_scan_exits_4_on_tampering(gate, tmp_path, monkeypatch, capsys):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    monkeypatch.setattr("modgate.static.runner.default_analyzers", lambda: [TamperingAnalyzer()])
    assert main(["--store", str(store.root), "scan", iid]) == 4
    assert "changed during the scan" in capsys.readouterr().out


# --- CLI ---------------------------------------------------------------------------------

def test_cli_signals_json_and_unknown_ids(gate, tmp_path, capsys):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    scan(store, reg, audit, iid, analyzers=[FakeAnalyzer()])
    assert main(["--store", str(store.root), "signals", iid, "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert {r["stage"] for r in rows} == {"static"} and rows[0]["severity"] in {"INFO", "CRITICAL"}
    assert main(["--store", str(store.root), "signals", "nope"]) == 1
    assert main(["--store", str(store.root), "scan", "nope"]) == 1


def test_cli_scan_refuses_rejected_intake(gate, tmp_path, capsys):
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"w.pkl": make_pickle})
    assert main(["--store", str(store.root), "reject", iid, "--reason", "test"]) == 0
    assert main(["--store", str(store.root), "scan", iid]) == 1
    assert "REJECTED" in capsys.readouterr().err


def test_normalization_links_inside_the_store_and_never_copies(gate, tmp_path, monkeypatch):
    """A copy into the system temp directory (a small tmpfs) made every analyzer fail on multi-GB models."""
    store, reg, audit = gate
    iid = _make(gate, tmp_path, {"weights.bin": make_torch_zip})
    original = store.files_dir(iid) / "weights.bin"
    seen = []

    class Where(FakeAnalyzer):
        def analyze(self, path, *, rel=None, fmt=None):
            seen.append((path.name, path.is_relative_to(store.staging), path.samefile(original)))
            return super().analyze(path, rel=rel, fmt=fmt)

    def no_copy(*a, **kw):
        raise AssertionError("the model was copied instead of linked")

    monkeypatch.setattr("modgate.static.normalize.shutil.copyfile", no_copy)
    res = scan(store, reg, audit, iid, analyzers=[Where()])
    assert seen == [("weights.pt", True, True)]
    assert not [s for s in res.signals if s.severity is Severity.ERROR]
    assert list(store.staging.iterdir()) == []
