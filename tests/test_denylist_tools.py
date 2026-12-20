"""The merged scanner deny lists: provenance, determinism and the keep-out decisions."""
from __future__ import annotations

import json
import re

import pytest

from modgate.static import denylist
from modgate.static.denylist import TOOLS_FILE, is_denied, is_denied_path

DATA = json.loads(TOOLS_FILE.read_text(encoding="utf-8"))
LABEL = re.compile(r"^(picklescan|modelscan|fickling|modelaudit)@\d+\.\d+\.\d+ \S")


def test_every_entry_names_tool_version_and_table():
    for kind in ("modules", "paths"):
        assert DATA[kind], kind
        for name, labels in DATA[kind].items():
            assert labels and all(LABEL.match(x) for x in labels), (name, labels)


def test_kept_out_entries_carry_a_reason():
    assert DATA["kept_out"]
    assert all(isinstance(r, str) and len(r) > 10 for r in DATA["kept_out"].values())


@pytest.mark.parametrize("module,name", [
    ("subprocess", "Popen"), ("pathlib", "PosixPath.write_text"),
    ("xml.etree.ElementTree", "parse"), ("functools", "reduce"), ("shlex", "shlex"),
])
def test_scanner_entries_are_denied(module, name):
    assert is_denied(module, name)


@pytest.mark.parametrize("module,name", [
    ("builtins", "dict"), ("builtins", "setattr"), ("functools", "partial"), ("typing", "Tuple"),
    ("pathlib", "PosixPath"), ("argparse", "Namespace"), ("collections", "OrderedDict"),
    ("inspect", "Signature"), ("xmlrpc.client", "Fault"),
])
def test_data_classes_stay_allowed(module, name):
    assert not is_denied(module, name)


def test_path_entries_split_at_the_class_name():
    assert denylist._split_path("pathlib.Path.chmod") == ("pathlib", "Path.chmod")
    assert denylist._split_path("os.system") == ("os", "system")
    assert is_denied_path("xml.etree.ElementTree.ElementTree.parse")


def test_malformed_file_fails_closed(tmp_path):
    bad = tmp_path / "d.json"
    bad.write_text("{not json")
    with pytest.raises(ValueError):
        denylist._merge_tools(bad)


def test_committed_file_matches_the_installed_scanners():
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    if not (root / "tools" / "venvs" / "fickling" / "bin" / "python").is_file():
        pytest.skip("scanner venvs not installed")
    r = subprocess.run([sys.executable, str(root / "tools" / "merge_denylists.py"), "--check"],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr
