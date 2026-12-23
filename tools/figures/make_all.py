#!/usr/bin/env python3
"""Build every thesis figure into docs/figures/ (PNG 300 dpi + SVG).

    tools/venvs/figures/bin/python tools/figures/make_all.py [name ...]

Set up the environment once:  tools/setup_figures.sh   (hash-pinned tools/requirements-figures.txt; the Graphviz
figures also need the ``dot`` program from the system package ``graphviz``). Figures read result files only.
"""
from __future__ import annotations

import importlib
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

FIGURES = {  # name -> (module, needs the dot program)
    "4.1": ("fig_4_1_mimari", True), "4.2": ("fig_4_2_karantina", False), "4.3": ("fig_4_3_gvisor", True),
    "4.4": ("fig_4_4_karar", True), "5.1": ("fig_5_1_venn", False), "5.2": ("fig_5_2_f1", False),
    "5.3": ("fig_5_3_coverage", False), "5.4": ("fig_5_4_scatter", False),
}


def main(argv: list[str]) -> int:
    wanted = argv or list(FIGURES)
    unknown = [n for n in wanted if n not in FIGURES]
    if unknown:
        print(f"unknown figure(s): {', '.join(unknown)}; known: {', '.join(FIGURES)}", file=sys.stderr)
        return 2
    missing = 0
    for name in wanted:
        module, needs_dot = FIGURES[name]
        if needs_dot and shutil.which("dot") is None:
            print(f"skipped {name}: the Graphviz program `dot` is not installed", file=sys.stderr)
            missing += 1
            continue
        for path in importlib.import_module(module).main():
            print(f"{name}: {path}")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
