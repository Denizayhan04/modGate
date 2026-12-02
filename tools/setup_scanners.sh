#!/usr/bin/env bash
# Create one isolated virtualenv per external scanner under tools/venvs/<name>/.
#
# Usage: tools/setup_scanners.sh [name ...]      (default: all four scanners)
#
# - Needs `uv` (https://docs.astral.sh/uv/): on PATH, via $UV, or in ./.venv/bin/uv.
# - Python 3.12 is fetched by uv (override with MODGATE_SCANNER_PYTHON); the core project
#   keeps running on the system Python.
# - Installs ONLY from the hash-pinned tools/requirements-<name>.txt (--require-hashes,
#   --no-deps). Network use: PyPI and uv's Python download, nothing else.
# - Lightest installs: no tensorflow / h5py / torch extras (see README, "Aşama 2").
#
# Regenerate a lock file (after editing tools/requirements-<name>.in):
#   uv pip compile --universal --python-version 3.12 --generate-hashes \
#       -o tools/requirements-<name>.txt tools/requirements-<name>.in
set -euo pipefail

cd "$(dirname "$0")/.."
UV="${UV:-}"
if [ -z "$UV" ]; then
  if command -v uv >/dev/null 2>&1; then UV=uv
  elif [ -x .venv/bin/uv ]; then UV=.venv/bin/uv
  else echo "error: uv not found (pip install uv, or brew install uv)" >&2; exit 1
  fi
fi
PY="${MODGATE_SCANNER_PYTHON:-3.12}"
NAMES=("$@")
[ ${#NAMES[@]} -gt 0 ] || NAMES=(picklescan modelscan fickling modelaudit)

"$UV" python install "$PY"
for name in "${NAMES[@]}"; do
  req="tools/requirements-$name.txt"
  [ -f "$req" ] || { echo "error: $req not found" >&2; exit 1; }
  echo "==> $name"
  rm -rf "tools/venvs/$name"
  "$UV" venv --quiet --python "$PY" "tools/venvs/$name"
  "$UV" pip install --quiet --python "tools/venvs/$name/bin/python" \
      --require-hashes --no-deps -r "$req"
  "tools/venvs/$name/bin/python" -I -c \
      "import importlib.metadata as m; print('$name', m.version('$name'))"
done
