"""Integration tests against the real scanner venvs (tools/setup_scanners.sh).

Synthetic canary samples only; nothing is ever deserialized (scanners read bytes).
"""
import pytest
from conftest import make_pickle, make_safetensors
from samplegen import CANARY_OS_SYSTEM_P2, write_canary_pickle, write_canary_torch_zip

from modgate import signals
from modgate.cli import main
from modgate.intake import intake
from modgate.signals import Severity
from modgate.static.external import ExternalScanner
from modgate.static.fickling import FicklingScanner
from modgate.static.modelaudit import ModelAuditScanner
from modgate.static.modelscan import ModelScanScanner
from modgate.static.picklescan import PickleScanScanner
from modgate.static.runner import default_analyzers, scan

pytestmark = pytest.mark.scanner

ALL = [PickleScanScanner, ModelScanScanner, FicklingScanner, ModelAuditScanner]


@pytest.fixture(params=ALL, ids=lambda c: c.name)
def scanner(request):
    sc = request.param()
    if not sc.binary().is_file():
        pytest.skip(f"{sc.name} venv missing (run tools/setup_scanners.sh)")
    return sc


def test_version_is_pinned_and_known(scanner):
    pinned = {"picklescan": "1.0.5", "modelscan": "0.8.8", "fickling": "0.1.13", "modelaudit": "0.2.59"}
    assert scanner.version() == pinned[scanner.name]


def test_canary_pickle_flagged(scanner, tmp_path):
    p = write_canary_pickle(tmp_path / "m.pkl")
    sigs = scanner.analyze(p, rel="m.pkl", fmt="pickle")
    assert {s.severity for s in sigs} & {Severity.CRITICAL, Severity.SUSPICIOUS}


def test_canary_torch_zip_flagged(scanner, tmp_path):
    p = write_canary_torch_zip(tmp_path / "m.pt")
    sigs = scanner.analyze(p, rel="m.pt", fmt="pytorch_zip")
    assert {s.severity for s in sigs} & {Severity.CRITICAL, Severity.SUSPICIOUS}


def test_benign_pickle_is_not_flagged(scanner, tmp_path):
    p = make_pickle(tmp_path / "w.pkl")
    sigs = scanner.analyze(p, rel="w.pkl", fmt="pickle")
    assert not {s.severity for s in sigs} & {Severity.CRITICAL, Severity.SUSPICIOUS, Severity.ERROR}


def test_disguised_canary_through_full_stage(gate, tmp_path, capsys):
    """Acceptance: model.safetensors that is really a pickle gets CRITICAL/SUSPICIOUS."""
    store, reg, audit = gate
    if not all(a.binary().is_file() for a in default_analyzers() if isinstance(a, ExternalScanner)):
        pytest.skip("scanner venvs missing")
    d = tmp_path / "m"
    d.mkdir()
    write_canary_pickle(d / "model.safetensors")
    make_safetensors(d / "real.safetensors")
    iid = intake(store, reg, audit, d).id
    res = scan(store, reg, audit, iid)
    flagged = [s for s in res.signals if s.file == "model.safetensors"
               and s.severity in (Severity.CRITICAL, Severity.SUSPICIOUS)]
    assert len({s.source for s in flagged}) >= 2
    assert signals.load(reg, iid, "static")
    assert reg.get(iid)["status"] == "SCANNING"
    assert audit.verify() == []
    assert main(["--store", str(store.root), "scan", iid]) == 0
    assert main(["--store", str(store.root), "signals", iid]) == 0


@pytest.mark.parametrize("normalize", [True, False])
def test_modelscan_on_disguised_canary_with_and_without_normalization(gate, tmp_path, normalize):
    store, reg, audit = gate
    sc = ModelScanScanner()
    if not sc.binary().is_file():
        pytest.skip("modelscan venv missing")
    p = write_canary_pickle(tmp_path / "model.safetensors", CANARY_OS_SYSTEM_P2)
    iid = intake(store, reg, audit, p).id
    assert reg.files(iid)[0]["format"] == "pickle"
    res = scan(store, reg, audit, iid, analyzers=[sc], normalize=normalize)
    mine = [s for s in res.signals if s.source.startswith("modelscan@")]
    kinds = {s.kind for s in mine}
    if normalize:
        assert "unsafe_operator" in kinds and "unsupported_format" not in kinds
        assert all(s.evidence["scanned_path"] == "model.pkl" for s in mine)
    else:
        assert kinds == {"unsupported_format", "not_scanned"}
        assert all(s.evidence["scanned_path"] == "model.safetensors" for s in mine)
    assert all(s.evidence["original_path"] == "model.safetensors" for s in mine)
    assert all(s.evidence["normalized"] is normalize for s in mine)
