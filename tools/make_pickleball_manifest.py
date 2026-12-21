#!/usr/bin/env python3
"""Write the bench manifest for the PickleBall evaluation set (outside the frozen rule set).

    python tools/make_pickleball_manifest.py --malicious-root DIR --benign-root DIR [--out DIR]

Malicious files are the lines of ``<malicious-root>/model-list.txt`` (paths relative to that root). Benign files
are found the way PickleBall's ``evaluation/enforcement/load_all.py`` finds them: every file below the root that
matches ``*.bin``, ``*.pkl``, ``*pt`` or ``*pth``, except ``training_args.bin`` and ``tfevents.bin``.

Only paths are listed and SHA-256 digests computed: no file content is parsed or loaded (apart from the text of
model-list.txt). A symlink, a path leaving its root or a listed file that does not exist is an error and nothing
is written. Writes ``MANIFEST.tsv`` and ``overlap.tsv`` (files whose digest is also in the dev or interim
manifest) to ``--out``.

Exit code: 0 = written and the counts are as expected; 2 = written but the counts differ; 1 = error.
"""
from __future__ import annotations

import argparse
import csv
import fnmatch
import hashlib
import os
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
EXPECTED_MALICIOUS, EXPECTED_BENIGN = 84, 252
PATTERNS = ("*.bin", "*.pkl", "*pt", "*pth")                   # exactly as in load_all.py (no dot before pt/pth)
EXCLUDED_NAMES = {"training_args.bin", "tfevents.bin"}
COLUMNS = ("sha256", "label", "source", "path", "notes", "label_dispute")
KNOWN_SETS = ("data/dev/MANIFEST.tsv", "data/interim/MANIFEST.tsv")


class ManifestError(Exception):
    pass


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _root(path: Path) -> Path:
    if not path.is_dir():
        raise ManifestError(f"not a directory: {path}")
    return path.resolve()


def _checked(root: Path, rel: str) -> Path:
    """``root/rel`` as a regular file reached without any symlink and without leaving ``root``."""
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise ManifestError(f"path leaves the root: {rel!r}")
    if any(c in rel for c in "\t\r\n"):
        raise ManifestError(f"tab or newline in a path: {rel!r}")
    cur = root
    for part in p.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ManifestError(f"symlink: {cur}")
    if not cur.is_file():
        raise ManifestError(f"listed or found, but not a regular file on disk: {cur}")
    return cur


def malicious_files(root: Path) -> list[Path]:
    lst = _checked(root, "model-list.txt")
    rels = [line.strip() for line in lst.read_text(encoding="utf-8").splitlines() if line.strip()]
    files = [_checked(root, r) for r in rels]
    if len(set(files)) != len(files):
        raise ManifestError("model-list.txt names a file more than once")
    return files


def benign_files(root: Path) -> list[Path]:
    def fail(e: OSError):
        raise ManifestError(f"cannot list {e.filename}: {e.strerror}")

    out = []
    for d, dirs, names in os.walk(root, onerror=fail, followlinks=False):
        for name in dirs + names:
            if (Path(d) / name).is_symlink():                  # would be skipped or followed silently
                raise ManifestError(f"symlink: {Path(d) / name}")
        for name in names:
            if name not in EXCLUDED_NAMES and any(fnmatch.fnmatchcase(name, p) for p in PATTERNS):
                out.append(_checked(root, (Path(d) / name).relative_to(root).as_posix()))
    return sorted(out)


def known_hashes(repo: Path = REPO) -> dict[str, str]:
    known: dict[str, str] = {}
    for rel in KNOWN_SETS:
        mf = repo / rel
        if not mf.is_file():
            raise ManifestError(f"cannot check overlap, missing {mf}")
        with open(mf, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
                known[r["sha256"].lower()] = f"{rel}: {r['path']}"
    return known


def build(malicious_root: Path, benign_root: Path, repo: Path = REPO) -> tuple[list[dict], list[dict]]:
    mal, ben = _root(malicious_root), _root(benign_root)
    if mal.is_relative_to(ben) or ben.is_relative_to(mal):
        raise ManifestError("the two roots must be separate directories")
    known = known_hashes(repo)
    groups = (("malicious", malicious_files(mal)), ("benign", benign_files(ben)))
    rows, overlap = [], []
    for label, files in groups:
        for path in files:
            if any(c in str(path) for c in "\t\r\n"):
                raise ManifestError(f"tab or newline in a path: {str(path)!r}")
            digest = sha256(path)
            rows.append({"sha256": digest, "label": label, "source": f"pickleball-{label}", "path": str(path),
                         "notes": "", "label_dispute": ""})
            if digest in known:
                overlap.append({"sha256": digest, "label": label, "path": str(path), "also_in": known[digest]})
    return rows, overlap


def _write(path: Path, columns: tuple[str, ...], rows: list[dict]) -> None:
    lines = ["\t".join(columns)] + ["\t".join(r[c] for c in columns) for r in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def size_report(rows: list[dict], top: int = 10) -> str:
    """Largest files and extension counts, from ``stat`` and the names only."""
    sized = sorted(((Path(r["path"]).stat().st_size, r["label"], r["path"]) for r in rows), reverse=True)
    lines = [f"total size {sum(s for s, _, _ in sized) / 2**30:.2f} GiB; largest {min(top, len(sized))}:"]
    lines += [f"  {s / 2**30:7.2f} GiB  {label:<9} {path}" for s, label, path in sized[:top]]
    lines.append("extensions (malicious / benign):")
    count = Counter((Path(p).suffix or "(none)", label) for _, label, p in sized)
    exts = sorted({e for e, _ in count})
    lines += [f"  {e:<8} {count[e, 'malicious']:>4} / {count[e, 'benign']}" for e in exts]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--malicious-root", type=Path, required=True)
    ap.add_argument("--benign-root", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=REPO / "data/pickleball", help="default: data/pickleball (not in git)")
    args = ap.parse_args(argv)
    try:
        rows, overlap = build(args.malicious_root, args.benign_root)
        args.out.mkdir(parents=True, exist_ok=True)
        _write(args.out / "MANIFEST.tsv", COLUMNS, rows)
        _write(args.out / "overlap.tsv", ("sha256", "label", "path", "also_in"), overlap)
    except (ManifestError, OSError, UnicodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    mal = sum(r["label"] == "malicious" for r in rows)
    ben = len(rows) - mal
    print(f"malicious {mal} (expected {EXPECTED_MALICIOUS}), benign {ben} (expected {EXPECTED_BENIGN}), "
          f"distinct digests {len({r['sha256'] for r in rows})}, overlap with dev/interim {len(overlap)}")
    print(f"written: {args.out / 'MANIFEST.tsv'} and {args.out / 'overlap.tsv'}")
    print(size_report(rows))
    if (mal, ben) != (EXPECTED_MALICIOUS, EXPECTED_BENIGN):
        print("counts differ from the expected ones: check before running the benchmark", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
