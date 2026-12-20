#!/usr/bin/env python3
"""Merge the dangerous-global lists of the four pinned scanners into ``static/denylist_tools.json``.

    python tools/merge_denylists.py            # (re)write the file; prints what was added
    python tools/merge_denylists.py --check    # exit 1 if the committed file differs from what the venvs give

Each scanner is asked in its own venv (a subprocess that imports the scanner's module-level tables; no model is
loaded). Only entries the native deny list (``static/denylist.py``) does not already cover are written. Every
entry keeps the tool, its pinned version and the table it came from, e.g. ``fickling@0.1.13 fickle.UNSAFE_GLOBALS``.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from modgate.static import denylist as native  # noqa: E402

# The module merges the generated file when imported; the generator needs the native list alone.
native.DENY.clear()
native.DENY.update({m: v for m, (v, _) in native._RAW.items()})

OUT = ROOT / "src" / "modgate" / "static" / "denylist_tools.json"

# Whole-module entries the scanners list but ModGate does not take: benign models legitimately reference these
# modules, so only the dangerous *names* inside them may be denied (and the native list / opcode.py already do that).
KEEP_OUT_MODULES = {
    "builtins": "type constructors (int, dict, ...) are everywhere; the dangerous builtins are listed by name",
    "__builtin__": "Python 2 name of builtins; same reason",
    "__builtins__": "alias of builtins; same reason",
    "functools": "functools.partial is resolved by opcode.py (what it wraps decides)",
    "operator": "operator.itemgetter/getitem appear in dill and numpy pickles; dangerous names are listed individually",
    "_operator": "same as operator",
    "inspect": "inspect.Signature/Parameter are plain data used by fastai and dill",
    "argparse": "argparse.Namespace holds training arguments",
    "dataclasses": "dataclass helpers; dataclasses._create_fn is listed by name where it is a gadget",
    "logging": "loggers are pickled with models; the gadget (logging.config) is listed by name",
    "types": "types.SimpleNamespace / MethodType appear in ordinary pickles",
    "typing": "typing aliases are plain data",
    "_frozen_importlib": "ModuleSpec/BuiltinImporter are data; code runs only via a later call that opcode.py sees",
    "_frozen_importlib_external": "SourceFileLoader is built (not run) by dill when it pickles modules; same reason",
    "posixpath": "pure path-string helpers; the danger is what they re-export (posixpath.os), which opcode.py resolves",
    "ntpath": "same as posixpath",
    "xmlrpc.client": "Fault/Binary/DateTime are data classes; this module is not a loader",
    "xmlrpc.server": "same as xmlrpc.client",
    "joblib": "joblib.numpy_pickle wrappers are how every joblib model stores its arrays",
    "cloudpickle": "code-object constructors are reported in their own column (detector), not alarms",
    "dill": "same as cloudpickle",
    "dill._dill": "same as cloudpickle",
}
KEEP_OUT_NAMES = {
    "getattr": "what getattr is applied to decides (opcode.py resolves it)",
    "functools.partial": "what partial wraps decides (opcode.py resolves it)",
    "functools.partialmethod": "same as functools.partial",
    "builtins.setattr": "attribute assignment on an object being rebuilt is how pickle/dill restore state",
    "builtins.delattr": "same as setattr",
    "builtins.vars": "read-only view of an object's attributes",
    "builtins.dir": "read-only listing of an object's attributes",
    "codecs.encode": "bytes reconstruction in Python 2 era numpy pickles; codecs.decode (obfuscation) is kept",
}

PRELUDE = """
import json


def norm(v):
    return v if v == "*" else sorted([v] if isinstance(v, str) else v)

"""

PROBES = {
    "picklescan": ("picklescan.scanner._unsafe_globals", """
import picklescan.scanner as s
t = s._unsafe_globals
d = {m: norm(v) for m, v in t.items()}
print(json.dumps({"tables": {"picklescan.scanner._unsafe_globals": d}}))
"""),
    "modelscan": ("modelscan.settings.DEFAULT_SETTINGS['unsafe_globals']", """
from modelscan.settings import DEFAULT_SETTINGS as S
t = {m: norm(v) for sev, d in S["unsafe_globals"].items() for m, v in d.items()}
print(json.dumps({"tables": {"modelscan.settings unsafe_globals": t}}))
"""),
    "fickling": ("fickling.fickle", """
import fickling.fickle as f
mods = {m: "*" for m in f.UNSAFE_IMPORTS}
glob = {}
for m, n in f.UNSAFE_GLOBALS:
    glob.setdefault(m, []).append(n)
g = {m: sorted(v) for m, v in glob.items()}
print(json.dumps({"tables": {"fickle.UNSAFE_IMPORTS": mods, "fickle.UNSAFE_GLOBALS": g,
                             "fickle.UNSAFE_GLOBAL_PATHS": {"": sorted(f.UNSAFE_GLOBAL_PATHS)}}}))
"""),
    "modelaudit": ("modelaudit.scanners.pickle_scanner", """
import modelaudit.scanners.pickle_scanner as p
s = p.SUSPICIOUS_GLOBALS
print(json.dumps({"tables": {
    "pickle_scanner.ALWAYS_DANGEROUS_MODULES": {m: "*" for m in p.ALWAYS_DANGEROUS_MODULES},
    "pickle_scanner.ALWAYS_DANGEROUS_FUNCTIONS": {"": sorted(p.ALWAYS_DANGEROUS_FUNCTIONS)},
    "pickle_scanner.SUSPICIOUS_GLOBALS": {m: norm(v) for m, v in s.items()}}}))
"""),
}


def probe(tool: str) -> tuple[str, dict]:
    py = ROOT / "tools" / "venvs" / tool / "bin" / "python"
    code = PRELUDE + PROBES[tool][1]
    r = subprocess.run([str(py), "-I", "-c", code], capture_output=True, text=True, timeout=120, check=True)
    ver = subprocess.run([str(py), "-I", "-c", f"import importlib.metadata as m; print(m.version('{tool}'))"],
                         capture_output=True, text=True, timeout=60, check=True).stdout.strip()
    return ver, json.loads(r.stdout)["tables"]


def add_path(paths: dict, kept_out: dict, full: str, label: str) -> None:
    if "." not in full:                                    # a bare name is a builtin (Python 2 style pickles too)
        full = f"builtins.{full}"
    bare = full.split(".", 1)[1] if full.startswith(("builtins.", "__builtin__.", "__builtins__.")) else full
    key = next((k for k in (full, bare, f"builtins.{bare}") if k in KEEP_OUT_NAMES), None)
    if key:
        kept_out[key] = KEEP_OUT_NAMES[key]
    elif not native.is_denied_path(full):
        paths.setdefault(full, []).append(label)


def build() -> dict:
    modules: dict[str, list[str]] = {}
    paths: dict[str, list[str]] = {}
    kept_out: dict[str, str] = {}
    for tool in PROBES:
        ver, tables = probe(tool)
        for table, entries in tables.items():
            label = f"{tool}@{ver} {table}"
            for module, names in entries.items():
                if names == "*":
                    if module in KEEP_OUT_MODULES:
                        kept_out[module] = KEEP_OUT_MODULES[module]
                    elif any(k == module or k.startswith(module + ".") for k in native.DENY):
                        # the native list names the dangerous members of this module; keep that finer decision
                        kept_out[module] = "native deny list lists individual names (static/denylist.py)"
                    elif not native.is_denied(module, "x"):
                        modules.setdefault(module, []).append(label)
                    continue
                for n in ([names] if isinstance(names, str) else names):
                    add_path(paths, kept_out, f"{module}.{n}" if module else n, label)
    # a module that is denied as a whole makes its path entries redundant
    paths = {p: s for p, s in paths.items() if not any(p == m or p.startswith(m + ".") for m in modules)}
    return {"note": "Generated by tools/merge_denylists.py from the pinned scanners' own tables; do not edit by hand.",
            "kept_out": dict(sorted(kept_out.items())),
            "modules": {m: sorted(set(s)) for m, s in sorted(modules.items())},
            "paths": {p: sorted(set(s)) for p, s in sorted(paths.items())}}


def main(argv: list[str]) -> int:
    data = build()
    text = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
    if "--check" in argv:
        same = OUT.is_file() and OUT.read_text(encoding="utf-8") == text
        print("denylist_tools.json is up to date" if same else "denylist_tools.json differs")
        return 0 if same else 1
    OUT.write_text(text, encoding="utf-8")
    print(f"{len(data['modules'])} modules and {len(data['paths'])} paths added to {OUT.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
