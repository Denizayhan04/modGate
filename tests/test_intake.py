import json
import os
import stat

import pytest
from conftest import make_hf_dir, make_pickle, make_safetensors

from modgate.cli import main
from modgate.intake import IntakeError, intake, verify
from modgate.registry import Status, TransitionError
from modgate.util import sha256_file


def test_directory_intake_registers_everything(gate, tmp_path):
    store, reg, audit = gate
    src = make_hf_dir(tmp_path / "bert")
    res = intake(store, reg, audit, src, source="hf://test/bert")

    assert res.status == "QUARANTINED"
    assert res.max_risk == "low"
    assert [f.path for f in res.files] == ["config.json", "model.safetensors", "sub/tokenizer.json"]

    qfile = store.files_dir(res.id) / "model.safetensors"
    assert sha256_file(qfile) == sha256_file(src / "model.safetensors")
    assert not os.access(qfile, os.W_OK) or os.geteuid() == 0
    assert stat.S_IMODE(qfile.stat().st_mode) == 0o444

    manifest = json.loads((store.intake_dir(res.id) / "manifest.json").read_text())
    assert manifest["manifest_digest"] == res.manifest_digest
    assert reg.get(res.id)["status"] == "QUARANTINED"
    assert verify(store, reg, res.id) == []
    assert audit.verify() == []
    assert not any(store.staging.iterdir())


def test_symlink_inside_model_is_refused(gate, tmp_path):
    store, reg, audit = gate
    src = make_hf_dir(tmp_path / "m")
    (src / "evil").symlink_to("/etc/passwd")
    with pytest.raises(IntakeError, match="symlink"):
        intake(store, reg, audit, src)
    assert reg.list() == []
    assert not any(store.staging.iterdir())


def test_fifo_is_refused(gate, tmp_path):
    store, reg, audit = gate
    src = make_hf_dir(tmp_path / "m")
    os.mkfifo(src / "pipe")
    with pytest.raises(IntakeError, match="special file"):
        intake(store, reg, audit, src)


def test_control_char_in_name_is_refused(gate, tmp_path):
    store, reg, audit = gate
    src = make_hf_dir(tmp_path / "m")
    (src / "bad\nname.json").write_text("{}")
    with pytest.raises(IntakeError, match="unsafe character"):
        intake(store, reg, audit, src)


def test_size_limit(gate, tmp_path):
    store, reg, audit = gate
    with pytest.raises(IntakeError, match="limit"):
        intake(store, reg, audit, make_safetensors(tmp_path / "m.safetensors"), max_bytes=10)


def test_tampering_is_detected(gate, tmp_path):
    store, reg, audit = gate
    res = intake(store, reg, audit, make_safetensors(tmp_path / "m.safetensors"))
    q = store.files_dir(res.id) / "m.safetensors"
    os.chmod(q, 0o644)
    q.write_bytes(q.read_bytes() + b"x")
    os.chmod(store.files_dir(res.id), 0o755)
    (store.files_dir(res.id) / "extra.bin").write_bytes(b"x")
    problems = verify(store, reg, res.id)
    assert any("content changed" in p for p in problems)
    assert any("unexpected file" in p for p in problems)


def test_known_bad_hash_is_auto_rejected(gate, tmp_path):
    store, reg, audit = gate
    bad = make_pickle(tmp_path / "bad.pkl")
    first = intake(store, reg, audit, bad)
    reg.set_status(first.id, Status.REJECTED, "scanner", "malicious opcode")

    (tmp_path / "again").mkdir()
    (tmp_path / "again" / "renamed.bin").write_bytes(bad.read_bytes())
    second = intake(store, reg, audit, tmp_path / "again")
    assert second.status == "REJECTED"
    assert "previously rejected" in second.warnings[0]
    assert reg.history(second.id)[0]["reason"].startswith("matches previously rejected")


def test_duplicate_content_warns(gate, tmp_path):
    store, reg, audit = gate
    m = make_safetensors(tmp_path / "m.safetensors")
    a = intake(store, reg, audit, m)
    b = intake(store, reg, audit, m)
    assert a.manifest_digest == b.manifest_digest
    assert any(a.id in w for w in b.warnings)


def test_status_transitions_enforced(gate, tmp_path):
    store, reg, audit = gate
    res = intake(store, reg, audit, make_safetensors(tmp_path / "m.safetensors"))
    with pytest.raises(TransitionError):
        reg.set_status(res.id, Status.RELEASED, "x")
    reg.set_status(res.id, Status.SCANNING, "scanner")
    assert [h["to_status"] for h in reg.history(res.id)] == ["QUARANTINED", "SCANNING"]


def test_audit_chain_detects_edit(gate, tmp_path):
    store, reg, audit = gate
    for i in range(3):
        intake(store, reg, audit, make_safetensors(tmp_path / f"m{i}.safetensors"))
    lines = store.audit.read_text().splitlines()
    entry = json.loads(lines[1])
    entry["data"]["submitter"] = "someone-else"
    lines[1] = json.dumps(entry, sort_keys=True)
    store.audit.write_text("\n".join(lines) + "\n")
    problems = audit.verify()
    assert any("line 2" in p and "modified" in p for p in problems)


def test_cli_end_to_end(tmp_path, capsys):
    st = str(tmp_path / "store")
    src = make_hf_dir(tmp_path / "bert")
    assert main(["--store", st, "intake", str(src), "--json"]) == 0
    iid = json.loads(capsys.readouterr().out)["id"]
    assert main(["--store", st, "verify", iid]) == 0
    assert main(["--store", st, "show", iid]) == 0
    assert main(["--store", st, "list"]) == 0
    assert main(["--store", st, "reject", iid, "--reason", "test"]) == 0
    assert main(["--store", st, "audit-verify"]) == 0
    assert main(["--store", st, "intake", str(tmp_path / "nope")]) == 1
