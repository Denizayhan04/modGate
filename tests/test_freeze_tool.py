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
                   "hash-pinned", "interim files present", "no earlier bench result on interim/heldout"):
        assert any(needle in n for n in names), needle
