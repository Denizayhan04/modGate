"""Deny-list entries added from the interim set, and their provenance labels."""
from __future__ import annotations

import pytest

from modgate.static import denylist
from modgate.static.denylist import is_denied, is_denied_path

GADGETS = [
    "distutils.spawn.spawn", "sympy.utilities.lambdify.lambdify",
    "sympy.utilities._compilation.compilation.compile_run_strings",
    "sympy.utilities._compilation.compilation._write_sources_to_build_dir",
    "sympy.physics.quantum.qasm.read_qasm_file", "sympy.utilities.source.get_class",
    "sympy.printing.tests.test_repr.sT", "numpy.lib.npyio.savetxt", "numpy.savetxt", "numpy.core._ufunc_reconstruct",
    "numpy.core.__init__._ufunc_reconstruct", "xml.etree.ElementInclude.default_loader",
    "idlelib.calltip.get_entity", "idlelib.autocomplete.AutoComplete", "dataclasses._create_fn",
]


@pytest.mark.parametrize("path", GADGETS)
def test_interim_gadget_is_denied(path):
    assert is_denied_path(path)


@pytest.mark.parametrize("module,name", [
    ("numpy.core.multiarray", "_reconstruct"), ("numpy", "ndarray"), ("numpy", "dtype"),
    ("dataclasses", "dataclass"), ("xml.etree.ElementTree", "Element"), ("sympy.core.symbol", "Symbol"),
])
def test_neighbours_stay_allowed(module, name):
    assert not is_denied(module, name)


def test_entries_carry_their_provenance():
    assert denylist.SOURCES["distutils.spawn"].startswith("interim:")
    assert denylist.SOURCES["xmlrpc.server"].startswith("dev:")
    assert "interim:" in denylist.SOURCES["numpy"] and "dev:" in denylist.SOURCES["numpy"]
