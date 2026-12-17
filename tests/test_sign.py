"""Signing stage. Logic tests use a fake signer; the integration tests run the real pinned model_signing venv
(skipped when tools/venvs/model-signing is not installed). Nothing loads a model."""
import json
from pathlib import Path

import pytest
from conftest import make_pickle, make_safetensors
from test_convert import converting  # noqa: F401  (fixture)
from test_decide import scanned
from test_sandbox_stage import CONVERTED, result, run, with_move

from modgate import cli
from modgate.convert import finalize
from modgate.decide import decide, load_policy
from modgate.registry import Status
from modgate.sign import (
    ATTESTATION,
    ModelSigningTool,
    SignError,
    SignStateError,
    SignToolError,
    release_dir,
    sign,
    signature_path,
    verify_signature,
)
from modgate.util import sha256_file

VENV = Path(__file__).parents[1] / "tools" / "venvs" / "model-signing"
real = pytest.mark.skipif(not (VENV / "bin" / "model_signing").exists(), reason="model-signing venv not installed")


class FakeTool:
    """Signature = digest of every file's name and bytes; verify recomputes it (like the real manifest check)."""

    def describe(self):
        return "model-signing@fake"

    @staticmethod
    def _digest(d: Path) -> str:
        import hashlib
        h = hashlib.sha256()
        for p in sorted(x for x in d.rglob("*") if x.is_file()):
            h.update(str(p.relative_to(d)).encode() + b"\0" + sha256_file(p).encode())
        return h.hexdigest()

    def sign(self, d, sig, key):
        sig.parent.mkdir(parents=True, exist_ok=True)
        sig.write_text(self._digest(d))

    def verify(self, d, sig, pub):
        return None if sig.read_text() == self._digest(d) else "digest mismatch"


@pytest.fixture
def keys(tmp_path):
    k, p = tmp_path / "k" / "signing.key", tmp_path / "k" / "signing.pub"
    k.parent.mkdir()
    k.write_text("private")
    p.write_text("public")
    return k, p


@pytest.fixture
def signing(gate, converting):  # noqa: F811
    store, reg, audit = gate
    assert finalize(store, reg, audit, converting).ok
    return converting


def test_sign_builds_release_attestation_and_records(gate, signing, keys):
    store, reg, audit = gate
    res = sign(store, reg, audit, signing, FakeTool(), *keys)
    assert res.files == ["m.safetensors"]                               # the conversion, never m.pkl
    out = release_dir(store, signing)
    assert sorted(p.name for p in out.iterdir()) == ["attestation.json", "m.safetensors"]
    (conv,) = reg.conversions(signing)
    assert sha256_file(out / "m.safetensors") == conv["output_sha256"]
    st = json.loads((out / ATTESTATION).read_text())
    pred, decision = st["predicate"], reg.get_decision(signing)
    assert st["subject"] == [{"name": "m.safetensors", "digest": {"sha256": conv["output_sha256"]}}]
    assert pred["manifest_digest"] == reg.get(signing)["manifest_digest"]
    assert pred["decision"] == {"verdict": "CONVERT_ONLY", "policy_sha256": decision["policy_sha256"]}
    assert pred["policy_sha256"] == sha256_file(Path(__file__).parents[1] / "src/modgate/decide/policy.json")
    assert pred["files"] == [{"release": "m.safetensors", "source": "m.pkl", "converted": True,
                              "source_sha256": reg.files(signing)[0]["sha256"]}]
    sig = reg.get_signature(signing)
    assert sig["attestation_sha256"] == res.attestation_sha256 == sha256_file(out / ATTESTATION)
    assert reg.get(signing)["status"] == Status.SIGNING.value        # RELEASED means published
    assert audit.verify() == []


def test_attestation_binds_the_last_audit_entry_before_signing(gate, signing, keys):
    store, reg, audit = gate
    before = audit.last()
    sign(store, reg, audit, signing, FakeTool(), *keys)
    anchor = json.loads((release_dir(store, signing) / ATTESTATION).read_text())["predicate"]["audit"]
    assert anchor == {"seq": before["seq"], "last_hash": before["hash"]}
    assert audit.last()["seq"] == before["seq"] + 1                      # the sign entry itself comes after


def test_verify_signature_ok_then_detects_every_tamper(gate, signing, keys):
    store, reg, audit = gate
    sign(store, reg, audit, signing, FakeTool(), *keys)
    assert verify_signature(store, reg, audit, signing, FakeTool(), keys[1]).ok
    out = release_dir(store, signing)

    def check(expect):
        res = verify_signature(store, reg, audit, signing, FakeTool(), keys[1])
        assert not res.ok and any(expect in p for p in res.problems), res.problems

    f = out / "m.safetensors"
    out.chmod(0o755), f.chmod(0o644)
    f.write_bytes(b"EVIL")
    check("signature does not verify")
    check("do not match the attestation")
    # restore by re-signing, then break other links
    sign(store, reg, audit, signing, FakeTool(), *keys)
    reg.record_decision(signing, "ACCEPT", "f" * 64, {})
    check("decision/policy does not match")
    reg.record_decision(signing, "CONVERT_ONLY", reg.get_decision(signing)["policy_sha256"], {})


def test_attestation_edit_and_wrong_public_key_and_audit_tamper(gate, signing, keys, tmp_path):
    store, reg, audit = gate
    sign(store, reg, audit, signing, FakeTool(), *keys)
    other = tmp_path / "other.pub"
    other.write_text("another key")
    res = verify_signature(store, reg, audit, signing, FakeTool(), other)
    assert any("public key differs" in p for p in res.problems)
    lines = audit.path.read_text().splitlines()
    audit.path.write_text("\n".join(lines[:3] + [lines[3].replace("0", "1", 1)] + lines[4:]) + "\n")
    res = verify_signature(store, reg, audit, signing, FakeTool(), keys[1])
    assert not res.ok and any("audit" in p for p in res.problems)


def test_refusals_leave_nothing_signed(gate, tmp_path, keys, converting):  # noqa: F811
    store, reg, audit = gate
    with pytest.raises(SignStateError):
        sign(store, reg, audit, converting, FakeTool(), *keys)           # CONVERTING, not SIGNING
    assert finalize(store, reg, audit, converting).ok
    with pytest.raises(SignError, match="key pair"):
        sign(store, reg, audit, converting, FakeTool(), tmp_path / "no.key", tmp_path / "no.pub")
    reg.record_decision(converting, "REJECT", "x" * 64, {})
    with pytest.raises(SignError, match="only ACCEPT or CONVERT_ONLY"):
        sign(store, reg, audit, converting, FakeTool(), *keys)
    assert reg.get_signature(converting) is None and not release_dir(store, converting).exists()


def test_tampered_quarantine_or_conversion_is_not_signed(gate, signing, keys):
    store, reg, audit = gate
    conv = store.root / reg.conversions(signing)[0]["output_path"]
    conv.chmod(0o644)
    conv.write_bytes(b"changed")
    with pytest.raises(SignError, match="changed between"):
        sign(store, reg, audit, signing, FakeTool(), *keys)
    assert reg.get_signature(signing) is None and not release_dir(store, signing).exists()
    assert not signature_path(store, signing).parent.exists()


def test_failing_tool_is_fail_closed(gate, signing, keys):
    store, reg, audit = gate

    class Broken(FakeTool):
        def sign(self, d, sig, key):
            raise SignToolError("boom")

    with pytest.raises(SignError, match="boom"):
        sign(store, reg, audit, signing, Broken(), *keys)
    assert reg.get_signature(signing) is None and not release_dir(store, signing).exists()


def test_accept_releases_the_original_files(gate, tmp_path, keys):
    store, reg, audit = gate
    iid = scanned(gate, make_safetensors(tmp_path / "w.safetensors"))
    assert decide(store, reg, audit, iid, policy=load_policy()).verdict.value == "ACCEPT"
    res = sign(store, reg, audit, iid, FakeTool(), *keys)
    assert res.files == ["w.safetensors"]
    assert sha256_file(release_dir(store, iid) / "w.safetensors") == reg.files(iid)[0]["sha256"]


def test_mixed_intake_ships_converted_plus_passthrough(gate, tmp_path, keys):
    store, reg, audit = gate
    d = tmp_path / "pkg"
    d.mkdir()
    make_pickle(d / "m.pkl")
    make_safetensors(d / "w.safetensors")
    iid = scanned(gate, d)
    run(gate, iid, with_move(gate, iid, result(CONVERTED)))
    decide(store, reg, audit, iid, policy=load_policy())
    assert finalize(store, reg, audit, iid).ok
    assert sign(store, reg, audit, iid, FakeTool(), *keys).files == ["m.safetensors", "w.safetensors"]


# --- the real pinned model_signing ---------------------------------------------------------------------

@real
def test_real_model_signing_roundtrip(gate, signing, tmp_path):
    store, reg, audit = gate
    tool = ModelSigningTool()
    key, pub = tmp_path / "ks" / "signing.key", tmp_path / "ks" / "signing.pub"
    tool.keygen(key, pub)
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    with pytest.raises(SignToolError):
        tool.keygen(key, pub)                                            # never overwrites
    res = sign(store, reg, audit, signing, tool, key, pub)
    assert res.tool == "model-signing@1.1.1"
    assert verify_signature(store, reg, audit, signing, tool, pub).ok

    out = release_dir(store, signing)
    out.chmod(0o755)
    (out / "m.safetensors").chmod(0o644)
    (out / "m.safetensors").write_bytes(b"tampered")
    bad = verify_signature(store, reg, audit, signing, tool, pub)
    assert not bad.ok and any("signature does not verify" in p for p in bad.problems)


@real
def test_real_extra_file_and_wrong_key_fail(gate, signing, tmp_path):
    store, reg, audit = gate
    tool = ModelSigningTool()
    key, pub = tmp_path / "a" / "s.key", tmp_path / "a" / "s.pub"
    key2, pub2 = tmp_path / "b" / "s.key", tmp_path / "b" / "s.pub"
    tool.keygen(key, pub)
    tool.keygen(key2, pub2)
    sign(store, reg, audit, signing, tool, key, pub)
    out = release_dir(store, signing)
    sig = signature_path(store, signing)
    assert tool.verify(out, sig, pub2) is not None                       # other public key
    out.chmod(0o755)
    (out / "extra.txt").write_text("not signed")
    assert tool.verify(out, sig, pub) is not None                        # file that was not signed


@real
def test_cli_keygen_sign_verify(gate, signing, tmp_path, capsys, monkeypatch):
    store, *_ = gate
    monkeypatch.setenv("MODGATE_SIGNING_DIR", str(tmp_path / "sd"))
    base = ["--store", str(store.root)]
    assert cli.main(["keygen"]) == cli.EXIT_OK
    assert cli.main(base + ["sign", signing]) == cli.EXIT_OK
    assert cli.main(base + ["verify-signature", signing]) == cli.EXIT_OK
    assert "OK" in capsys.readouterr().out
    out = release_dir(store, signing)
    out.chmod(0o755)
    (out / ATTESTATION).chmod(0o644)
    (out / ATTESTATION).write_text("{}")
    assert cli.main(base + ["verify-signature", signing]) == cli.EXIT_VERIFY
