#!/usr/bin/env python3
"""Preflight for freezing the v1 rules (README: "Ara test seti ve dondurma prosedürü").

    python tools/freeze.py check [--skip-tests]   # read-only; exit 1 if the freeze must not happen yet
    python tools/freeze.py manifest               # sha256 of every frozen file (for data/interim/FREEZE.md)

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
    "tools/requirements-fickling.txt", "tools/requirements-guest.txt", "tools/requirements-modelaudit.txt",
    "tools/requirements-modelscan.txt", "tools/requirements-picklescan.txt", "tools/build_guest.sh",
]
POLICY = ROOT / "src/modgate/decide/policy.json"
FORBIDDEN_RESULT_DATASETS = ("data/interim", "data/heldout")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def frozen_files() -> list[str]:
    out = git("ls-files", "--", *FROZEN).split("\n")
    return sorted(p for p in out if p and not p.endswith((".pyc", "CHANGELOG.md")))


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
        if meta.get("dataset") == "data/dev" and "modgate:full" in meta.get("systems", []):
            if best is None or meta["created"] > best[1]["created"]:
                best = (p, meta)
    return best


def checks(skip_tests: bool) -> list[tuple[str, bool, str]]:
    res: list[tuple[str, bool, str]] = []

    def add(name: str, ok: bool, note: str = "") -> None:
        res.append((name, ok, note))

    status = git("status", "--porcelain").strip()
    add("working tree clean", not status, status.replace("\n", "; ")[:200])
    policy = json.loads(POLICY.read_text())
    add("policy is still the unfrozen dev version", policy["frozen"] is False and policy["version"] == "1-dev",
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

    pins = [p for p in FROZEN if p.startswith("tools/requirements-")]
    unhashed = [p for p in pins if "--hash=sha256:" not in (ROOT / p).read_text()]
    add("scanner requirements are hash-pinned", not unhashed, ", ".join(unhashed))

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
    add("no earlier bench result on interim/heldout", not used, ", ".join(used))

    if not skip_tests:
        py = ROOT / ".venv/bin/python"
        py = str(py) if py.exists() else sys.executable
        r = subprocess.run([py, "-m", "ruff", "check", "src", "tests", "tools"], cwd=ROOT,
                           capture_output=True, text=True)
        add("ruff clean", r.returncode == 0, r.stdout.strip().splitlines()[-1] if r.returncode else "")
        r = subprocess.run([py, "-m", "pytest", "-q", "-x"], cwd=ROOT, capture_output=True, text=True)
        add("pytest green", r.returncode == 0, (r.stdout.strip().splitlines() or [""])[-1])
    return res


def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else "check"
    if cmd == "manifest":
        for rel in frozen_files():
            print(f"{sha256(ROOT / rel)}  {rel}")
        return 0
    if cmd != "check":
        print(__doc__)
        return 2
    results = checks("--skip-tests" in argv)
    for name, ok, note in results:
        print(f"[{'ok' if ok else 'FAIL'}] {name}" + (f"  ({note})" if note else ""))
    bad = [n for n, ok, _ in results if not ok]
    print("\nready to freeze" if not bad else f"\nNOT ready: {len(bad)} check(s) failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
