from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).parents[1]


def load():
    spec = importlib.util.spec_from_file_location("freeze_tool", ROOT / "tools" / "freeze.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_frozen_set_covers_the_rule_files_and_never_data():
    files = load().frozen_files()
    for must in ("src/modgate/decide/policy.json", "src/modgate/decide/engine.py", "src/modgate/static/opcode.py",
                 "src/modgate/static/denylist.py", "src/modgate/static/normalize.py", "src/modgate/sandbox/rules.py",
                 "src/modgate/static/applicability.json", "tools/requirements-picklescan.txt"):
        assert must in files, must
    assert not any(f.startswith("data/") for f in files)


def test_check_is_read_only_and_names_every_precondition(monkeypatch):
    mod = load()
    names = [n for n, _, _ in mod.checks(skip_tests=True)]
    for needle in ("working tree clean", "policy is still", "latest dev bench ran on the current rule files",
                   "hash-pinned", "interim files present", "no earlier bench result on heldout"):
        assert any(needle in n for n in names), needle


def _mini_repo(tmp_path):
    import subprocess
    (tmp_path / "src/modgate/decide").mkdir(parents=True)
    (tmp_path / "src/modgate/decide/engine.py").write_text("x = 1\n")
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools/requirements-a.txt").write_text("a==1 --hash=sha256:00\n")
    (tmp_path / "other.py").write_text("not frozen\n")
    for cmd in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
        subprocess.run(["git", *cmd], cwd=tmp_path, check=True)


def test_verify_detects_changed_missing_and_unrecorded_files(tmp_path, capsys):
    import subprocess
    mod = load()
    _mini_repo(tmp_path)
    files = mod.frozen_files(tmp_path)
    assert files == ["src/modgate/decide/engine.py", "tools/requirements-a.txt"]
    md = tmp_path / "FREEZE.md"
    lines = "\n".join(f"{mod.sha256(tmp_path / f)}  {f}" for f in files)
    md.write_text(f"{mod.BEGIN}\n{lines}\n{mod.END}\n")
    assert mod.verify(md, tmp_path) == 0
    (tmp_path / "src/modgate/decide/engine.py").write_text("x = 2\n")          # a rule file changed after the freeze
    assert mod.verify(md, tmp_path) == 1 and "changed: src/modgate/decide/engine.py" in capsys.readouterr().out
    (tmp_path / "src/modgate/decide/engine.py").write_text("x = 1\n")
    (tmp_path / "src/modgate/decide/new.py").write_text("y\n")
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)                # a new rule file nobody recorded
    assert mod.verify(md, tmp_path) == 1 and "not recorded: src/modgate/decide/new.py" in capsys.readouterr().out


def test_unreadable_installed_guest_manifest_is_not_taken_as_ok():
    mod = load()
    res = {n: ok for n, ok, _ in mod.checks(skip_tests=True)}
    name = "installed guest rootfs manifest == built manifest"
    assert res[name] is False or mod.environment()["guest_installed_manifest_sha256"] is not None


def test_any_unfrozen_dev_version_passes_the_policy_check(tmp_path, monkeypatch):
    mod = load()
    policy = tmp_path / "policy.json"
    monkeypatch.setattr(mod, "POLICY", policy)
    for version, frozen, expected in (("2-dev", False, True), ("2", False, False), ("2-dev", True, False)):
        policy.write_text(f'{{"version": "{version}", "frozen": {str(frozen).lower()}}}')
        (ok,) = [ok for name, ok, _ in mod.checks(skip_tests=True) if name.startswith("policy is still")]
        assert ok is expected, version


def test_verify_checks_the_newest_recorded_freeze(tmp_path, capsys):
    mod = load()
    _mini_repo(tmp_path)
    good = "\n".join(f"{mod.sha256(tmp_path / f)}  {f}" for f in mod.frozen_files(tmp_path))
    old = "0" * 64 + "  src/modgate/decide/engine.py"
    md = tmp_path / "FREEZE.md"
    md.write_text(f"{mod.BEGIN}\n{old}\n{mod.END}\n\n{mod.BEGIN}\n{good}\n{mod.END}\n")
    assert mod.verify(md, tmp_path) == 0
