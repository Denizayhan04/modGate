#!/usr/bin/env bash
# One-time host setup for the gVisor sandbox. Needs root for most stages; every stage first
# prints what it does and the exact commands, then asks before running them.
#
#   tools/setup_sandbox.sh --print [stage ...]     show everything, run nothing (no root needed)
#   sudo tools/setup_sandbox.sh [stage ...]        run the stages, asking before each one
#   sudo tools/setup_sandbox.sh --yes [stage ...]  run without asking (still prints)
#   --store DIR   the ModGate store the sandbox may read from and write results to
#                 (default: <repo>/modgate-store); only used by the wrapper stage
#
# Stages (default: all that exist, in this order):
#   runsc   install gVisor (runsc) from the official apt repository and record its version
#   dirs    create the root-owned directories the sandbox wrapper uses
#   rootfs  copy the guest tree built by tools/build_guest.sh to /var/lib/modgate/rootfs as a
#           root-owned tree (replaces an older one) and verify it against its manifest
#   wrapper install /usr/local/sbin/modgate-sandbox-run, /etc/modgate/sandbox.conf and the
#           sudoers rule for the invoking user (validated with visudo before it is installed)
#
# Nothing here changes how ModGate itself runs: no ModGate component ever runs as root.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PRINT=0
YES=0
STORE="$REPO/modgate-store"
STAGES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --print) PRINT=1 ;;
    --yes) YES=1 ;;
    --store) shift; STORE="${1:?--store needs a directory}" ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) STAGES+=("$1") ;;
  esac
  shift
done
[ ${#STAGES[@]} -gt 0 ] || STAGES=(runsc dirs rootfs wrapper)

if [ "$PRINT" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  echo "error: run with sudo (or use --print to only show what would happen)" >&2
  exit 1
fi

KEYRING=/usr/share/keyrings/gvisor-archive-keyring.gpg
LISTFILE=/etc/apt/sources.list.d/gvisor.list
STATE_DIR=/var/lib/modgate
CONF_DIR=/etc/modgate
WRAPPER=/usr/local/sbin/modgate-sandbox-run
SUDOERS=/etc/sudoers.d/modgate
CALLER="${SUDO_USER:-${USER:-user}}"

# step "<what it does>" "<one shell command, fixed text, shown exactly as it runs>"
step() {
  printf '\n-- %s\n   $ %s\n' "$1" "$2"
  [ "$PRINT" -eq 1 ] && return 0
  if [ "$YES" -eq 0 ]; then
    read -r -p "   run this? [y/N] " ans
    [ "$ans" = "y" ] || { echo "   not run; stopping because later steps depend on it" >&2; exit 1; }
  fi
  bash -c "$2"
}

stage_runsc() {
  echo "== runsc: install gVisor from https://gvisor.dev/docs/user_guide/install/"
  step "apt prerequisites for a signed third-party repository" \
    "apt-get install -y apt-transport-https ca-certificates curl gnupg"
  step "fetch the repository signing key (the next step prints its fingerprint for you to check)" \
    "curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor -o $KEYRING"
  step "show the key fingerprint (compare with the gVisor install page)" \
    "gpg --show-keys --with-fingerprint $KEYRING"
  step "register the repository (release channel), trusted only through that key" \
    "echo \"deb [arch=\$(dpkg --print-architecture) signed-by=$KEYRING] https://storage.googleapis.com/gvisor/releases release main\" > $LISTFILE"
  step "refresh package lists and install runsc" \
    "apt-get update && apt-get install -y runsc"
  step "record the installed version; every sandbox result carries it too" \
    "install -d -m 0700 $STATE_DIR && { dpkg -l runsc; runsc --version; } > $STATE_DIR/runsc-version.txt && cat $STATE_DIR/runsc-version.txt"
}

stage_dirs() {
  echo "== dirs: root-owned working directories (sandbox jobs are created and removed here)"
  step "state and job directories, readable only by root" \
    "install -d -m 0700 -o root -g root $STATE_DIR $STATE_DIR/jobs"
  step "configuration directory" \
    "install -d -m 0755 -o root -g root $CONF_DIR"
}

stage_rootfs() {
  echo "== rootfs: the guest's file system (Python + torch). Root-owned so the guest can never alter it"
  local src="$REPO/build/guest"
  [ "$PRINT" -eq 1 ] || [ -x "$src/opt/modgate-guest/python/bin/python3.12" ] \
    || { echo "error: $src is missing; run tools/build_guest.sh first (no root needed)" >&2; exit 1; }
  step "copy the built tree next to the final location" \
    "rm -rf $STATE_DIR/rootfs.new && cp -a $src $STATE_DIR/rootfs.new"
  step "make everything root-owned and not writable by anyone else (symlinks are not followed)" \
    "chown -R -h root:root $STATE_DIR/rootfs.new && chmod -R go-w $STATE_DIR/rootfs.new && chmod 1777 $STATE_DIR/rootfs.new/tmp"
  step "switch to the new tree and remove the old one" \
    "{ [ ! -e $STATE_DIR/rootfs ] || mv $STATE_DIR/rootfs $STATE_DIR/rootfs.old; } && mv $STATE_DIR/rootfs.new $STATE_DIR/rootfs && rm -rf $STATE_DIR/rootfs.old"
  step "verify the copied files against the manifest written at build time" \
    "cd $STATE_DIR/rootfs && sha256sum --quiet -c opt/modgate-guest/MANIFEST.sha256 && echo manifest ok"
}

stage_wrapper() {
  echo "== wrapper: the only root-owned piece; ModGate itself never runs as root"
  [ "$CALLER" != root ] || { echo "error: run through sudo from your own account, not as root" >&2; exit 1; }
  local conf tmp
  conf="{\"allowed_roots\": [\"$STORE\"], \"caller_uid\": $(id -u "$CALLER" 2>/dev/null || echo 0), \"caller_gid\": $(id -g "$CALLER" 2>/dev/null || echo 0)}"
  step "install the wrapper (root-owned, not writable by anyone else)" \
    "install -m 0755 -o root -g root $REPO/tools/sandbox/modgate-sandbox-run $WRAPPER"
  step "configuration: which user may call it and which directory tree it may read from / write to" \
    "install -d -m 0755 -o root -g root $CONF_DIR && printf '%s\\n' '$conf' > $CONF_DIR/sandbox.conf && chown root:root $CONF_DIR/sandbox.conf && chmod 0644 $CONF_DIR/sandbox.conf && cat $CONF_DIR/sandbox.conf"
  step "sudoers rule: user $CALLER may run exactly this one program as root without a password (checked with visudo -c before it is installed)" \
    "tmp=\$(mktemp) && echo '$CALLER ALL=(root) NOPASSWD: $WRAPPER' > \$tmp && visudo -cf \$tmp && install -m 0440 -o root -g root \$tmp $SUDOERS && rm -f \$tmp && visudo -c"
}

for s in "${STAGES[@]}"; do
  case "$s" in
    runsc) stage_runsc ;;
    dirs) stage_dirs ;;
    rootfs) stage_rootfs ;;
    wrapper) stage_wrapper ;;
    *) echo "error: unknown stage '$s'" >&2; exit 1 ;;
  esac
done
echo
echo "done."
