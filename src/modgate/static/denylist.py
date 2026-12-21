"""Callables that must never appear in a model pickle (stdlib-only data + matcher).

Every entry names where it comes from. Sources are file:line inside the pinned scanner
packages (``tools/venvs/<tool>/lib/python3.12/site-packages/``) or the prompt-02 table.
``"*"`` means every name of the module and of its submodules; a set lists names (a dotted
name such as ``InteractiveInterpreter.runcode`` also matches below it).

``getattr`` and ``functools.partial`` are not listed: what they are applied to decides
(``opcode.py`` resolves it).
Names are matched after ``normalize()``, i.e. Python 2 names are mapped to Python 3 ones
with the standard library's ``_compat_pickle`` tables.
"""
from __future__ import annotations

import _compat_pickle
import json
from pathlib import Path

TOOLS_FILE = Path(__file__).with_name("denylist_tools.json")

ALL = "*"

PS = "picklescan 1.0.5 picklescan/scanner.py"
MS = "modelscan 0.8.8 modelscan/settings.py"
P02 = "prompts/02-opcode-analizi-ve-dev-seti.md (Bölüm A tablosu)"
# Added after the first dev measurement (12 malicious dev files only reached REJECT through the sandbox). Each entry
# below names the upstream source line that makes it a gadget; none is something a model weight file references.
# Their provenance is "dev" (``DEV_ADDED``).
CPY312 = "CPython 3.12.16 Lib/"
CPY38 = "CPython v3.8.18 Lib/"
SYMPY = "sympy 1.12 sympy/"
NP1 = "numpy v1.26.4 numpy/"
NP2 = "numpy 2.5.5 numpy/lib/_npyio_impl.py"

# module -> "*" or frozenset of names;  value 2: source
_RAW: dict[str, tuple[object, str]] = {
    "os": (ALL, f"{PS}:122+ ; {MS}:94+"),
    "posix": (ALL, f"{PS} (alias of os on Linux) ; {MS}"),
    "nt": (ALL, f"{PS} (alias of os on Windows) ; {MS}"),
    "subprocess": (ALL, f"{PS} ; {MS}"),
    "sys": (ALL, f"{PS} ; {MS}"),
    "socket": (ALL, f"{PS} ; {MS}"),
    "ssl": (ALL, f"{PS} (DNS exfiltration)"),
    "shutil": (ALL, f"{PS} ; {MS}"),
    "runpy": (ALL, f"{PS} ; {MS}"),
    "pty": (ALL, f"{PS} ; {MS}"),
    "pdb": (ALL, f"{PS} ; {MS}"),
    "bdb": (ALL, f"{PS} ; {MS}"),
    "asyncio": (ALL, f"{PS} ; {MS}"),
    "aiohttp": (ALL, f"{PS}"),
    "ctypes": (ALL, f"{PS} (foreign function interface)"),
    "commands": (ALL, f"{PS} (Python 2 precursor of subprocess)"),
    "httplib": (ALL, f"{PS} ; {MS} (HIGH)"),
    "webbrowser": (ALL, f"{PS} ; {MS} (HIGH)"),
    "requests.api": (ALL, f"{PS} ; {MS} (HIGH)"),
    "urllib.request": (ALL, f"{PS} (SSRF / exfiltration)"),
    "pickle": (ALL, f"{PS} ; {MS} (a pickle can load another file)"),
    "_pickle": (ALL, f"{PS} ; {MS}"),
    "pip": (ALL, f"{PS}"),
    "venv": (ALL, f"{PS}"),
    "timeit": (ALL, f"{PS}"),
    "profile": (ALL, f"{PS} (run() execs strings)"),
    "cProfile": (ALL, f"{PS} (run() execs strings)"),
    "pydoc": (ALL, f"{PS}"),
    "test": (ALL, f"{PS}"),
    "importlib": (ALL, P02),
    "numpy.f2py": (ALL, f"{PS} (calls eval)"),
    "numpy.testing._private.utils": (ALL, f"{PS} (runstring() is exec)"),
    "distutils.file_util": (ALL, f"{PS} (arbitrary file write)"),
    "_osx_support": (ALL, f"{PS}"),
    "_aix_support": (ALL, f"{PS}"),
    "_pyrepl": (ALL, f"{PS}"),
    "builtins": (frozenset({"eval", "exec", "compile", "__import__", "open", "breakpoint", "apply", "input"}),
                 f"{PS} (also {MS}:94+); __import__ and input: {P02} / Python docs"),
    "operator": (frozenset({"attrgetter", "itemgetter", "methodcaller"}), f"{PS}"),
    "_operator": (frozenset({"attrgetter", "itemgetter", "methodcaller"}), f"{PS}"),
    "types": (frozenset({"CodeType"}), f"{PS} (builds code objects)"),
    "logging": (frozenset({"FileHandler"}), f"{PS} (creates files)"),
    "_io": (frozenset({"FileIO"}), f"{PS} (reads arbitrary files)"),
    "code": (frozenset({"InteractiveInterpreter.runcode"}), f"{PS}"),
    "doctest": (frozenset({"debug_script", "_normalize_module"}),
                f"{PS} (debug_script) ; {CPY312}doctest.py:207 (_normalize_module: __import__ of a string)"),
    "ensurepip": (frozenset({"_run_pip"}), f"{PS}"),
    "imaplib": (frozenset({"IMAP4_stream"}), f"{PS} (runs a command)"),
    "pkgutil": (frozenset({"resolve_name"}), f"{PS} (resolves any attribute)"),
    "uuid": (ALL, f"{PS} (uuid._get_command_stdout runs commands)"),
    "trace": (frozenset({"Trace.run", "Trace.runctx", "CoverageResults"}),
              f"{PS} (Trace.run*) ; {CPY312}trace.py:174-175 (CoverageResults(infile=...) pickle.load()s a file)"),
    "xmlrpc.server": (frozenset({"resolve_dotted_attribute"}),
                      f"{CPY312}xmlrpc/server.py:124 (walks any dotted attribute path, like pkgutil.resolve_name)"),
    "unittest.mock": (frozenset({"_dot_lookup", "_importer"}),
                      f"{CPY38}unittest/mock.py:1213-1229 (__import__ of a string + getattr chain; "
                      "replaced by pkgutil.resolve_name in 3.9 but still importable from old-Python pickles)"),
    "lib2to3": (ALL, f"{PS} (lib2to3.pgen2.*) ; {CPY312}lib2to3/refactor.py:33,230 (__import__ of fixer names), "
                     ":324 (refactor_file reads and writes files), fixer_util.py:191 (attr_chain); "
                     "a source-rewriting tool removed in Python 3.13"),
    "sympy.parsing.sympy_parser": (frozenset({"eval_expr", "parse_expr"}),
                                   f"{SYMPY}parsing/sympy_parser.py:906 (eval of a string), :911"),
    "sympy.core.sympify": (frozenset({"sympify"}), f"{SYMPY}core/sympify.py:495 (string -> parse_expr -> eval)"),
    "sympy": (frozenset({"sympify", "parse_expr", "lazy_function"}),
              f"{SYMPY}__init__.py:30 (re-exports of the sympy.core.sympify / parsing / cache entries)"),
    "sympy.core.cache": (frozenset({"lazy_function"}),
                         f"{SYMPY}core/cache.py:179 (getattr(import_module(module), name): import + attribute)"),
    "sympy.external.importtools": (ALL, f"{SYMPY}external/importtools.py:87-90 (import_module wraps __import__)"),
    "sympy.external.tests.test_codegen": (ALL, f"{SYMPY}external/tests/test_codegen.py:125 "
                                               "(try_run: subprocess.call(shell=True))"),
    "numpy.distutils": (ALL, f"{NP1}distutils/cpuinfo.py:37-44 (command_info runs shell commands via "
                             f"subprocess.getstatusoutput), distutils/command/build_src.py:25-36 (subst_vars reads "
                             "and writes files); a build system, absent from numpy 2.5"),
    "numpy": (frozenset({"load", "loadtxt", "genfromtxt", "fromregex"}),
              f"{NP2}:312 (load: pickle.load when allow_pickle), :1120, :1735, :1632 (open a file by name)"),
    "numpy.lib.npyio": (frozenset({"load", "loadtxt", "genfromtxt", "fromregex"}), f"{NP2} (same functions)"),
    "numpy.lib._npyio_impl": (frozenset({"load", "loadtxt", "genfromtxt", "fromregex"}), f"{NP2} (same functions)"),
    "cloudpickle.cloudpickle": (
        frozenset({"_builtin_type", "_make_function", "_function_setstate", "_make_cell",
                   "_make_empty_cell", "subimport"}), f"{PS} (builds functions from code objects)"),
    "torch.serialization": (frozenset({"load"}), f"{PS} (loads another file)"),
    "torch.jit.unsupported_tensor_ops": (frozenset({"execWrapper"}), f"{PS}"),
    "torch.utils.collect_env": (frozenset({"run"}), f"{PS}"),
    "torch.utils.bottleneck.__main__": (frozenset({"run_cprofile", "run_autograd_prof"}), f"{PS}"),
    "torch._inductor.codecache": (frozenset({"compile_file"}), f"{PS}"),
    "torch._dynamo.guards": (frozenset({"GuardBuilder.get"}), f"{PS}"),
    "torch.fx.experimental.symbolic_shapes": (frozenset({"ShapeEnv.evaluate_guards_expression"}), f"{PS}"),
    "torch.utils._config_module": (frozenset({"ConfigModule.load_config"}), f"{PS} (pickle inside pickle)"),
    "torch.utils.data.datapipes.utils.decoder": (frozenset({"basichandlers"}), f"{PS} (pickle inside pickle)"),
}

DEV_ADDED = frozenset({
    "doctest", "trace", "xmlrpc.server", "unittest.mock", "lib2to3", "sympy.parsing.sympy_parser",
    "sympy.core.sympify", "sympy", "sympy.core.cache", "sympy.external.importtools",
    "sympy.external.tests.test_codegen", "numpy.distutils", "numpy", "numpy.lib.npyio", "numpy.lib._npyio_impl",
})

DENY: dict[str, object] = {m: v for m, (v, _) in _RAW.items()}
SOURCES: dict[str, str] = {m: f"dev: {s}" if m in DEV_ADDED else s for m, (_, s) in _RAW.items()}


# Gadgets of the 17 ``exp_N`` files of the interim set (``results/interim-v1/ANALYSIS.md``), added after that set
# had been run and measured. They are regression entries: a later hit on the interim set says nothing about
# generalisation. Sympy and test modules are listed as families.
_INTERIM: dict[str, tuple[object, str]] = {
    "distutils.spawn": (frozenset({"spawn"}), "interim: distutils/spawn.py spawn() runs a command"),
    "numpy": (frozenset({"savetxt"}), "interim: savetxt() writes a file by name"),
    "numpy.lib.npyio": (frozenset({"savetxt"}), "interim: savetxt() writes a file by name"),
    "numpy.lib._npyio_impl": (frozenset({"savetxt"}), "interim: same function in numpy 2"),
    "numpy.core": (frozenset({"_ufunc_reconstruct"}), "interim: __import__ of a string + getattr"),
    "numpy.core.__init__": (frozenset({"_ufunc_reconstruct"}), "interim: same function, other spelling"),
    "numpy._core": (frozenset({"_ufunc_reconstruct"}), "interim: same function in numpy 2"),
    "xml.etree.ElementInclude": (frozenset({"default_loader"}), "interim: opens and reads a file by name"),
    "dataclasses": (frozenset({"_create_fn"}), "interim: exec of a function body built from strings"),
    "sympy": (frozenset({"lambdify"}), "interim: re-export of sympy.utilities.lambdify.lambdify"),
    "sympy.utilities.lambdify": (ALL, "interim: lambdify() execs generated source"),
    "sympy.utilities._compilation": (ALL, "interim: compiles and runs source strings, writes files"),
    "sympy.utilities.source": (ALL, "interim: get_class() imports a module named by a string"),
    "sympy.physics.quantum.qasm": (ALL, "interim: read_qasm_file() opens a file by name"),
    "sympy.printing.tests": (ALL, "interim: test_repr.sT() evals a string"),
}


def _split_path(full: str) -> tuple[str, str]:
    """``xml.etree.ElementTree.ElementTree.parse`` -> module ``xml.etree.ElementTree``, name ``ElementTree.parse``."""
    parts = full.split(".")
    for i, seg in enumerate(parts[1:], start=1):
        if seg[:1].isupper():
            return ".".join(parts[:i]), ".".join(parts[i:])
    return ".".join(parts[:-1]), parts[-1]


def _merge_tools(path: Path = TOOLS_FILE) -> None:
    """Add what the four scanners deny (generated by ``tools/merge_denylists.py``), each with its source label.

    The file is part of the rule set and is hashed with it; a malformed file raises, so the analyzer fails closed.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    for module, labels in data["modules"].items():
        DENY[module] = ALL
        SOURCES[module] = "; ".join(labels)
    for full, labels in data["paths"].items():
        module, name = _split_path(full)
        current = DENY.get(module)
        if current == ALL:
            continue
        DENY[module] = frozenset(current or ()) | {name}
        SOURCES[module] = "; ".join(filter(None, [SOURCES.get(module), f"{name}: " + "; ".join(labels)]))


_merge_tools()


def _merge_interim() -> None:
    for module, (names, source) in _INTERIM.items():
        current = DENY.get(module)
        if current != ALL:
            DENY[module] = ALL if names == ALL else frozenset(current or ()) | names
        SOURCES[module] = "; ".join(filter(None, [SOURCES.get(module), source]))


_merge_interim()


def normalize(module: str, name: str) -> tuple[str, str]:
    """Map Python 2 pickle names (``__builtin__``, ``copy_reg``...) to their Python 3 names."""
    pair = _compat_pickle.NAME_MAPPING.get((module, name))
    if pair:
        return pair
    return _compat_pickle.IMPORT_MAPPING.get(module, module), name


# Modules that other modules commonly import and so re-export (``posixpath.os``, ``random._os``).
# Deliberately short: names such as ``test``, ``code`` or ``types`` occur as ordinary submodules.
REEXPORTED = frozenset({"builtins", "ctypes", "importlib", "os", "posix", "pty", "runpy", "shutil",
                        "socket", "subprocess", "sys"})


def is_denied(module: str, name: str) -> bool:
    """True if ``module.name`` (already normalized) is on the deny list, directly or re-exported."""
    if _listed(module, name):
        return True
    parts = module.split(".") + name.split(".")
    for i in range(1, len(parts)):              # the same path split elsewhere (module or class boundary differs)
        if _listed(".".join(parts[:i]), ".".join(parts[i:])):
            return True
    for i in range(1, len(parts) - 1):          # something must follow the re-exported module
        real = parts[i].lstrip("_")             # ``import os as _os``
        if real in REEXPORTED and _listed(real, ".".join(parts[i + 1:])):
            return True
    return False


def _listed(module: str, name: str) -> bool:
    parts = module.split(".")
    for i in range(1, len(parts) + 1):
        entry = DENY.get(".".join(parts[:i]))
        if entry is None:
            continue
        if entry == ALL:
            return True
        if i == len(parts) and any(name == n or name.startswith(n + ".") for n in entry):
            return True
    return False


def is_denied_path(full: str) -> bool:
    """Same for a dotted path whose module/name split is unknown (e.g. after getattr)."""
    parts = full.split(".")
    return any(is_denied(".".join(parts[:i]), ".".join(parts[i:])) for i in range(1, len(parts)))
