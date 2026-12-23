#!/usr/bin/env bash
# Create the figure virtualenv tools/venvs/figures/ from the hash-pinned tools/requirements-figures.txt.
#
# Usage: tools/setup_figures.sh        then:  tools/venvs/figures/bin/python tools/figures/make_all.py
#
# - Needs `uv` (on PATH, via $UV, or ./.venv/bin/uv); Python 3.12 as for the scanners (MODGATE_SCANNER_PYTHON).
# - Installs only from the hashes (--require-hashes). Network use: PyPI. Not part of the core: nothing in src/ imports it.
# - The Graphviz figures also need the `dot` program: sudo apt-get install -y graphviz  (run by the user).
#
# Regenerate the lock file after editing tools/requirements-figures.in:
#   uv pip compile --universal --python-version 3.12 --generate-hashes \
#       -o tools/requirements-figures.txt tools/requirements-figures.in
set -euo pipefail

cd "$(dirname "$0")/.."
UV="${UV:-}"
if [ -z "$UV" ]; then
  if command -v uv >/dev/null 2>&1; then UV=uv
  elif [ -x .venv/bin/uv ]; then UV=.venv/bin/uv
  else echo "error: uv not found (pip install uv)" >&2; exit 1
  fi
fi
PY="${MODGATE_SCANNER_PYTHON:-3.12}"
rm -rf tools/venvs/figures
"$UV" venv --quiet --python "$PY" tools/venvs/figures
"$UV" pip install --quiet --python tools/venvs/figures/bin/python --require-hashes -r tools/requirements-figures.txt
tools/venvs/figures/bin/python -I -c "import matplotlib, graphviz, rich; print('figures venv ok, matplotlib', matplotlib.__version__)"
command -v dot >/dev/null 2>&1 || echo "note: the Graphviz program 'dot' is missing (sudo apt-get install -y graphviz)"
