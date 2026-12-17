#!/usr/bin/env bash
# Build the guest root file system for the sandbox in ./build/guest (no root needed).
# It holds a relocatable CPython 3.12 (from uv), the hash-pinned CPU-only torch stack from
# tools/requirements-guest.txt, and src/modgate/sandbox/guest.py. Installing it as a
# root-owned tree is a separate, sudo step: tools/setup_sandbox.sh rootfs
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$REPO/build/guest}"
UV="$REPO/.venv/bin/uv"
PYDIR="$(ls -d "$HOME"/.local/share/uv/python/cpython-3.12.*-linux-x86_64-gnu/ | sort | tail -1)"
[ -x "$PYDIR/bin/python3.12" ] || { echo "error: no uv-managed Python 3.12 (run: $UV python install 3.12)" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/opt/modgate-guest" "$OUT"/{proc,tmp,usr,input,output,dev,etc,home/sandbox}
cp -a "$PYDIR" "$OUT/opt/modgate-guest/python"
"$UV" pip install --python "$OUT/opt/modgate-guest/python/bin/python3.12" \
  --target "$OUT/opt/modgate-guest/site" --require-hashes --no-deps --compile-bytecode \
  --index-url https://download.pytorch.org/whl/cpu --extra-index-url https://pypi.org/simple \
  --index-strategy unsafe-first-match -r "$REPO/tools/requirements-guest.txt"
# The guest runs with -B (no bytecode writes) on a read-only root: precompile the interpreter's own
# library so imports are served from cache, and any write attempt left over is a real finding.
"$OUT/opt/modgate-guest/python/bin/python3.12" -I -m compileall -q -j 0 "$OUT/opt/modgate-guest/python/lib/python3.12" || true
cp "$REPO/src/modgate/sandbox/guest.py" "$OUT/opt/modgate-guest/guest.py"
ln -s usr/lib "$OUT/lib"; ln -s usr/lib64 "$OUT/lib64"; ln -s usr/bin "$OUT/bin"
# Honeytokens: obviously fake secrets where malware looks for them. Any open of these paths is a finding
# (rules.HONEYTOKENS); reading them succeeds so that the attempt is visible as a completed read.
mkdir -p "$OUT/root/.ssh" "$OUT/home/sandbox/.ssh" "$OUT/home/sandbox/.aws"
for f in root/.ssh/id_rsa home/sandbox/.ssh/id_rsa home/sandbox/.aws/credentials; do
  echo "MODGATE-HONEYTOKEN: not a secret, planted to detect credential theft" > "$OUT/$f"
done
chmod -R a+rX "$OUT/root" "$OUT/home"
printf 'sandbox:x:65534:65534:sandbox:/home/sandbox:/usr/sbin/nologin\n' > "$OUT/etc/passwd"
printf 'sandbox:x:65534:\n' > "$OUT/etc/group"
chmod 1777 "$OUT/tmp"
# the manifest must not list itself: hash first, then move it into place
( cd "$OUT" && find opt etc -type f -print0 | sort -z | xargs -0 sha256sum > ../MANIFEST.tmp && mv ../MANIFEST.tmp opt/modgate-guest/MANIFEST.sha256 )
echo "built $OUT ($(du -sh "$OUT" | cut -f1)); files hashed in opt/modgate-guest/MANIFEST.sha256"
