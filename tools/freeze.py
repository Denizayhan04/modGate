#!/usr/bin/env python3
"""Preflight for freezing the v1 rules (README: "Ara test seti ve dondurma prosedürü").

    python tools/freeze.py check [--skip-tests] [--installed-manifest-sha256 HEX]
                                                  # read-only; exit 1 if the freeze must not happen yet
                                                  # HEX: sudo sha256sum <rootfs>/opt/modgate-guest/MANIFEST.sha256
    python tools/freeze.py manifest               # sha256 of every frozen file + environment (for FREEZE.md)
    python tools/freeze.py verify FREEZE.md [--root DIR]
                                                  # code under DIR (default: here) must hash as FREEZE.md says

Nothing here edits files, commits, tags or runs the interim set. It never opens ``data/heldout/`` and it
only checks that interim files exist (it does not read them).
"""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

# Whatever decides or measures a verdict is part of the rule set.
FROZEN = [
    "src/modgate/decide", "src/modgate/static", "src/modgate/sandbox", "src/modgate/convert",
    "src/modgate/formats.py", "src/modgate/signals.py", "src/modgate/bench",
    "tools/requirements-*.txt", "tools/build_guest.sh", "tools/sandbox",
]
BEGIN, END = "<!-- frozen-files:begin -->", "<!-- frozen-files:end -->"
POLICY = ROOT / "src/modgate/decide/policy.json"
FORBIDDEN_RESULT_DATASETS = ("data/heldout",)       # data/interim is development data from rules v2 on


def git(*args: str, root: Path = ROOT) -> str:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=True).stdout


def frozen_files(root: Path = ROOT) -> list[str]:
    return sorted(p for p in git("ls-files", "--", *FROZEN, root=root).split("\n") if p)


def run(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return f"unavailable ({type(e).__name__})"
    return (r.stdout or r.stderr).strip()


def verify_manifest_tree(base: Path) -> list[str]:
    """Check a built guest tree against the manifest build_guest.sh wrote into it; return the problems."""
    mf = base / "opt/modgate-guest/MANIFEST.sha256"
    if not mf.is_file():
        return ["manifest missing"]
    bad = []
    for line in mf.read_text().splitlines():
        digest, _, rel = line.partition("  ")
        f = base / rel
        if not f.is_file() or f.is_symlink() and not f.exists() or sha256(f) != digest:
            bad.append(rel)
    return bad


def environment(installed_override: str | None = None) -> dict:
    """What runs the rules besides the repo: sandbox binaries, guest tree, interpreter."""
    sandbox_run = Path("/usr/local/sbin/modgate-sandbox-run")
    runsc = shutil_which("runsc")
    build = ROOT / "build/guest"
    manifest = build / "opt/modgate-guest/MANIFEST.sha256"
    installed = Path("/var/lib/modgate/rootfs/opt/modgate-guest/MANIFEST.sha256")
    conf = Path("/etc/modgate/sandbox.conf")
    guest_py = build / "opt/modgate-guest/guest.py"
    try:
        installed_sha = sha256(installed)
    except OSError:
        installed_sha = installed_override       # root-only: the value comes from a sudo run by the user
    return {
        "runsc_version": run(["runsc", "--version"]).splitlines()[0] if runsc else "missing",
        "runsc_sha256": sha256(Path(runsc)) if runsc else None,
        "sandbox_wrapper_installed_sha256": sha256(sandbox_run) if sandbox_run.is_file() else None,
        "sandbox_wrapper_repo_sha256": sha256(ROOT / "tools/sandbox/modgate-sandbox-run"),
        "sandbox_conf_sha256": sha256(conf) if conf.is_file() else None,
        "guest_build_manifest_sha256": sha256(manifest) if manifest.is_file() else None,
        "guest_installed_manifest_sha256": installed_sha,
        "guest_py_in_build_sha256": sha256(guest_py) if guest_py.is_file() else None,
        "guest_py_in_repo_sha256": sha256(ROOT / "src/modgate/sandbox/guest.py"),
        "python": sys.version.split()[0],
    }


def shutil_which(name: str) -> str | None:
    import shutil
    return shutil.which(name)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def latest_dev_bench() -> tuple[Path, dict] | None:
    best = None
    for p in (ROOT / "bench-results").glob("*/results.json"):
        try:
            meta = json.loads(p.read_text())["meta"]
        except (OSError, ValueError, KeyError):
            continue
        if meta.get("dataset") == "data/dev" and {"modgate:gate", "modgate:full"} & set(meta.get("systems", [])):
            if best is None or meta["created"] > best[1]["created"]:
                best = (p, meta)
    return best


def checks(skip_tests: bool, installed: str | None = None) -> list[tuple[str, bool, str]]:
    res: list[tuple[str, bool, str]] = []

    def add(name: str, ok: bool, note: str = "") -> None:
        res.append((name, ok, note))

    status = git("status", "--porcelain").strip()
    add("working tree clean", not status, status.replace("\n", "; ")[:200])
    policy = json.loads(POLICY.read_text())
    add("policy is still the unfrozen dev version", policy["frozen"] is False and policy["version"].endswith("-dev"),
        f"version={policy['version']} frozen={policy['frozen']}")

    bench = latest_dev_bench()
    if bench is None:
        add("dev bench (full, sandbox) exists", False, "run: modgate bench --dataset data/dev --sandbox")
    else:
        path, meta = bench
        commit = meta["git"]["commit"]
        diff = git("diff", "--name-only", commit, "HEAD", "--", *FROZEN).split()
        add("latest dev bench ran on the current rule files", not diff and not meta["git"]["dirty"],
            f"{path.parent.name} @ {commit[:7]}" + (f"; changed since: {', '.join(diff[:4])}" if diff else ""))
        current = sha256(ROOT / "data/dev/MANIFEST.tsv")
        add("dev bench used the current dev manifest", meta["manifest_sha256"] == current, path.parent.name)
        failed = json.loads(path.read_text())["sandbox_failed_files"]
        add("dev bench had no sandbox failures", not failed, path.parent.name)

    pins = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "tools").glob("requirements-*.txt"))
    unhashed = [p for p in pins if "--hash=sha256:" not in (ROOT / p).read_text()]
    add("scanner requirements are hash-pinned", not unhashed, ", ".join(unhashed))

    env = environment(installed)
    add("sandbox wrapper installed == repo copy",
        env["sandbox_wrapper_installed_sha256"] == env["sandbox_wrapper_repo_sha256"],
        "re-run tools/setup_sandbox.sh wrapper")
    add("guest.py inside the built guest tree == repo copy",
        env["guest_py_in_build_sha256"] == env["guest_py_in_repo_sha256"], "re-run tools/build_guest.sh")
    problems = verify_manifest_tree(ROOT / "build/guest")
    add("built guest tree matches its own manifest", not problems, ", ".join(problems[:3]))
    inst = env["guest_installed_manifest_sha256"]
    add("installed guest rootfs manifest == built manifest",
        inst is not None and inst == env["guest_build_manifest_sha256"],
        "root-only, not verified: run  sudo sha256sum /var/lib/modgate/rootfs/opt/modgate-guest/MANIFEST.sha256  "
        "and pass the hash with --installed-manifest-sha256" if inst is None
        else "re-run tools/setup_sandbox.sh rootfs")

    manifest = ROOT / "data/interim/MANIFEST.tsv"
    with open(manifest, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    missing = [r["path"] for r in rows if not (ROOT / r["path"]).is_file()]
    add(f"interim files present ({len(rows)} listed)", not missing, f"{len(missing)} missing" if missing else "")
    used = []
    for p in (ROOT / "bench-results").glob("*/results.json"):
        try:
            ds = json.loads(p.read_text())["meta"]["dataset"]
        except (OSError, ValueError, KeyError):
            continue
        if ds.rstrip("/") in FORBIDDEN_RESULT_DATASETS:
            used.append(p.parent.name)
    add("no earlier bench result on heldout", not used, ", ".join(used))

    if not skip_tests:
        py = ROOT / ".venv/bin/python"
        py = str(py) if py.exists() else sys.executable
        r = subprocess.run([py, "-m", "ruff", "check", "src", "tests", "tools"], cwd=ROOT,
                           capture_output=True, text=True)
        add("ruff clean", r.returncode == 0, r.stdout.strip().splitlines()[-1] if r.returncode else "")
        r = subprocess.run([py, "-m", "pytest", "-q", "-x"], cwd=ROOT, capture_output=True, text=True)
        add("pytest green", r.returncode == 0, (r.stdout.strip().splitlines() or [""])[-1])
    return res


def verify(freeze_md: Path, root: Path) -> int:
    """Hash the frozen files under ``root`` and compare with the list recorded in ``freeze_md``.

    One file records every freeze, appended in order: the last block is the one checked. To check an older rule
    version, pass the FREEZE.md of its tag."""
    text = freeze_md.read_text()
    block = text[text.rindex(BEGIN) + len(BEGIN):text.rindex(END)]
    recorded = {rel: d for d, _, rel in (ln.partition("  ") for ln in block.strip().splitlines())}
    actual = {rel: sha256(root / rel) if (root / rel).is_file() else None for rel in frozen_files(root)}
    problems = [f"changed: {r}" for r in recorded if actual.get(r) != recorded[r] and r in actual]
    problems += [f"missing from tree: {r}" for r in recorded if r not in actual]
    problems += [f"not recorded: {r}" for r in actual if r not in recorded]
    for p in problems:
        print(p)
    verdict = "IDENTICAL" if not problems else "MISMATCH"
    print(f"{len(recorded)} recorded, {len(actual)} found under {root}: {verdict}")
    return 1 if problems else 0


def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else "check"
    if cmd == "manifest":
        print(BEGIN)
        for rel in frozen_files():
            print(f"{sha256(ROOT / rel)}  {rel}")
        print(END)
        inst = argv[argv.index("--installed-manifest-sha256") + 1] if "--installed-manifest-sha256" in argv else None
        print("\n```json\n" + json.dumps(environment(inst), indent=2) + "\n```")
        return 0
    if cmd == "verify":
        return verify(Path(argv[1]), Path(argv[argv.index("--root") + 1]) if "--root" in argv else ROOT)
    if cmd != "check":
        print(__doc__)
        return 2
    inst = argv[argv.index("--installed-manifest-sha256") + 1] if "--installed-manifest-sha256" in argv else None
    results = checks("--skip-tests" in argv, inst)
    for name, ok, note in results:
        print(f"[{'ok' if ok else 'FAIL'}] {name}" + (f"  ({note})" if note else ""))
    bad = [n for n, ok, _ in results if not ok]
    print("\nready to freeze" if not bad else f"\nNOT ready: {len(bad)} check(s) failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
