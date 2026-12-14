"""Callables that must never appear in a model pickle (stdlib-only data + matcher).

Every entry names where it comes from. Sources are file:line inside the pinned scanner
packages (``tools/venvs/<tool>/lib/python3.12/site-packages/``) or the prompt-02 table.
``"*"`` means every name of the module and of its submodules; a set lists names (a dotted
name such as ``InteractiveInterpreter.runcode`` also matches below it).

``getattr`` itself is not listed: its *arguments* decide (``opcode.py`` resolves them).
Names are matched after ``normalize()``, i.e. Python 2 names are mapped to Python 3 ones
with the standard library's ``_compat_pickle`` tables.
"""
from __future__ import annotations

import _compat_pickle

ALL = "*"

PS = "picklescan 1.0.5 picklescan/scanner.py"
MS = "modelscan 0.8.8 modelscan/settings.py"
P02 = "prompts/02-opcode-analizi-ve-dev-seti.md (Bölüm A tablosu)"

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
    "functools": (frozenset({"partial"}), f"{PS} (partial(os.system, ...))"),
    "operator": (frozenset({"attrgetter", "itemgetter", "methodcaller"}), f"{PS}"),
    "_operator": (frozenset({"attrgetter", "itemgetter", "methodcaller"}), f"{PS}"),
    "types": (frozenset({"CodeType"}), f"{PS} (builds code objects)"),
    "logging": (frozenset({"FileHandler"}), f"{PS} (creates files)"),
    "_io": (frozenset({"FileIO"}), f"{PS} (reads arbitrary files)"),
    "code": (frozenset({"InteractiveInterpreter.runcode"}), f"{PS}"),
    "doctest": (frozenset({"debug_script"}), f"{PS}"),
    "ensurepip": (frozenset({"_run_pip"}), f"{PS}"),
    "imaplib": (frozenset({"IMAP4_stream"}), f"{PS} (runs a command)"),
    "pkgutil": (frozenset({"resolve_name"}), f"{PS} (resolves any attribute)"),
    "uuid": (ALL, f"{PS} (uuid._get_command_stdout runs commands)"),
    "trace": (frozenset({"Trace.run", "Trace.runctx"}), f"{PS}"),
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

DENY: dict[str, object] = {m: v for m, (v, _) in _RAW.items()}
SOURCES: dict[str, str] = {m: s for m, (_, s) in _RAW.items()}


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
