"""Conversion stage: stored sandbox output + registry record, CONVERTING -> SIGNING. Fake backend, no model loaded."""
import json

import pytest
from conftest import make_pickle, make_safetensors
from test_decide import scanned
from test_sandbox_stage import CONVERTED, result, run, with_move

from modgate import cli
from modgate.convert import ConvertStateError, finalize
from modgate.decide import Verdict, decide, load_policy
from modgate.registry import Status
from modgate.sandbox.stage import converted_path
from modgate.util import sha256_file


@pytest.fixture
def converting(gate, tmp_path):
    """A pickle intake that went through the sandbox convert run and a CONVERT_ONLY decision."""
    store, reg, audit = gate
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    run(gate, iid, with_move(gate, iid, result(CONVERTED)))
    assert decide(store, reg, audit, iid, policy=load_policy()).verdict is Verdict.CONVERT_ONLY
    assert reg.get(iid)["status"] == Status.CONVERTING.value
    return iid


def test_sandbox_run_records_the_conversion(gate, converting):
    store, reg, _ = gate
    (c,) = reg.conversions(converting)
    out = converted_path(store, converting, 0)
    assert c["path"] == "m.pkl" and c["equivalent"] == 1 and c["tensor_count"] == 2
    assert c["output_path"] == out.relative_to(store.root).as_posix()
    assert c["output_sha256"] == sha256_file(out) and c["output_bytes"] == out.stat().st_size
    assert c["source_sha256"] == reg.files(converting)[0]["sha256"] and "release-FAKE" in c["runsc_version"]


def test_finalize_moves_converting_to_signing_and_audits(gate, converting):
    store, reg, audit = gate
    res = finalize(store, reg, audit, converting)
    assert res.ok and [o["path"] for o in res.outputs] == ["m.pkl"]
    assert reg.get(converting)["status"] == Status.SIGNING.value
    entry = [json.loads(raw) for _, raw in audit.entries() if json.loads(raw)["event"] == "convert"][-1]
    assert entry["data"]["ok"]
    assert entry["data"]["outputs"][0]["output_sha256"] == reg.conversions(converting)[0]["output_sha256"]
    assert audit.verify() == []
    assert [h["to_status"] for h in reg.history(converting)][-1] == "SIGNING"


def test_safe_files_in_the_same_intake_pass_through(gate, tmp_path):
    store, reg, audit = gate
    d = tmp_path / "pkg"
    d.mkdir()
    make_pickle(d / "m.pkl")
    make_safetensors(d / "w.safetensors")
    iid = scanned(gate, d)
    run(gate, iid, with_move(gate, iid, result(CONVERTED)))
    decide(store, reg, audit, iid, policy=load_policy())
    res = finalize(store, reg, audit, iid)
    assert res.ok and res.passthrough == ["w.safetensors"]


@pytest.mark.parametrize("damage", ["modify", "delete", "not_equivalent", "no_row", "wrong_source", "other_file"])
def test_any_inconsistency_rejects(gate, converting, damage):
    store, reg, audit = gate
    out = converted_path(store, converting, 0)
    if damage == "modify":
        out.chmod(0o644)
        out.write_bytes(b"EVIL")
    elif damage == "delete":
        out.unlink()
    elif damage == "not_equivalent":
        with reg.transaction() as c:
            c.execute("UPDATE conversions SET equivalent = 0")
    elif damage == "no_row":
        reg.clear_conversions(converting)
    elif damage == "wrong_source":
        with reg.transaction() as c:
            c.execute("UPDATE conversions SET source_sha256 = ?", ("0" * 64,))
    elif damage == "other_file":
        reg.record_conversion(converting, "ghost.pkl", "1" * 64, "x", "2" * 64, 1, True, 1, None)
    res = finalize(store, reg, audit, converting)
    assert not res.ok and res.problems
    assert reg.get(converting)["status"] == Status.REJECTED.value
    assert audit.verify() == []


def test_wrong_state_and_wrong_decision(gate, tmp_path, converting):
    store, reg, audit = gate
    other = scanned(gate, make_pickle(tmp_path / "n.pkl"))
    with pytest.raises(ConvertStateError):
        finalize(store, reg, audit, other)                       # still SCANNING
    reg.record_decision(converting, "ACCEPT", "x" * 64, {})
    res = finalize(store, reg, audit, converting)
    assert not res.ok and "not CONVERT_ONLY" in res.problems[0]


def test_rerunning_the_convert_run_replaces_old_outputs(gate, tmp_path):
    store, reg, audit = gate
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    run(gate, iid, with_move(gate, iid, result(CONVERTED)))
    first = reg.conversions(iid)
    run(gate, iid, with_move(gate, iid, result(CONVERTED)))
    assert len(reg.conversions(iid)) == len(first) == 1
    run(gate, iid, with_move(gate, iid, result({"status": "load_failed", "kind": "blocked_global"})))
    assert reg.conversions(iid) == [] and not converted_path(store, iid, 0).exists()


def test_cli_convert(gate, converting, capsys, monkeypatch):
    store, *_ = gate
    assert cli.main(["--store", str(store.root), "convert", converting]) == cli.EXIT_OK
    assert "SIGNING" in capsys.readouterr().out
    assert cli.main(["--store", str(store.root), "convert", converting]) == cli.EXIT_ERR   # no longer CONVERTING
