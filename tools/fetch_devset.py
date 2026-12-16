#!/usr/bin/env python3
"""Fetch the development samples listed in data/dev/MANIFEST.tsv and verify their SHA-256.

    python tools/fetch_devset.py [--root <repo root>]

Stdlib only. Files are written to disk as opaque bytes and never deserialized; they
include malicious samples, so never open them with pickle/torch/joblib.

* source must be ``hf://datasets/<org>/<name>@<40-hex revision>/<path>`` or
  ``hf://models/<org>/<name>@<40-hex revision>/<path>``; other sources (e.g. synthetic
  samples) are reported and skipped.
* rows whose notes start with ``excluded:`` are kept in the manifest but not fetched.
* destinations must stay inside ``data/dev/``.
* a download or an existing file whose SHA-256 differs from the manifest is deleted
  and reported (a bad existing file is then downloaded again).
* no token is sent. Exit code 1 if anything mismatched or failed, else 0.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import re
import sys
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO

SOURCE = re.compile(r"^hf://(?P<kind>datasets|models)/(?P<repo>[\w.-]+/[\w.-]+)@(?P<rev>[0-9a-f]{40})/(?P<path>.+)$")
REQUIRED = ("sha256", "source", "path")
CHUNK = 1 << 20


def url_for(source: str) -> str | None:
    m = SOURCE.match(source)
    if not m:
        return None
    prefix = "datasets/" if m["kind"] == "datasets" else ""
    return f"https://huggingface.co/{prefix}{m['repo']}/resolve/{m['rev']}/{urllib.parse.quote(m['path'])}"


def open_url(url: str) -> BinaryIO:
    req = urllib.request.Request(url, headers={"User-Agent": "fetch-devset"})
    return urllib.request.urlopen(req, timeout=120)


def destination(root: Path, rel: str) -> Path:
    dev = (root / "data" / "dev").resolve()
    dest = (root / rel).resolve()
    if not dest.is_relative_to(dev) or dest == dev / "MANIFEST.tsv":
        raise ValueError(f"path is not a sample location under data/dev/: {rel}")
    return dest


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while buf := f.read(CHUNK):
            h.update(buf)
    return h.hexdigest()


def download(url: str, dest: Path, expected: str, opener: Callable[[str], BinaryIO]) -> str:
    """Stream to a temporary file; keep it only if the hash matches. Returns the hash seen."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    h = hashlib.sha256()
    try:
        with opener(url) as src, open(part, "wb") as out:
            while buf := src.read(CHUNK):
                h.update(buf)
                out.write(buf)
        if h.hexdigest() == expected:
            os.chmod(part, 0o444)
            os.replace(part, dest)
    finally:
        part.unlink(missing_ok=True)
    return h.hexdigest()


def fetch(root: Path, opener: Callable[[str], BinaryIO] = open_url, log=print) -> int:
    manifest = root / "data" / "dev" / "MANIFEST.tsv"
    with open(manifest, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE)
        missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
        if missing:
            log(f"error: {manifest} lacks columns: {', '.join(missing)}")
            return 1
        rows = list(reader)

    counts = {"downloaded": 0, "present": 0, "skipped": 0, "excluded": 0, "mismatch": 0, "failed": 0}
    for row in rows:
        rel, expected = row["path"], (row["sha256"] or "").lower()
        if (row.get("notes") or "").startswith("excluded:"):
            counts["excluded"] += 1
            continue
        try:
            dest = destination(root, rel)
            if dest.is_file():
                actual = sha256_of(dest)
                if actual == expected:
                    counts["present"] += 1
                    continue
                dest.unlink()
                counts["mismatch"] += 1
                log(f"MISMATCH {rel}: existing file had sha256 {actual}, deleted")
            url = url_for(row["source"])
            if url is None:
                counts["skipped"] += 1
                log(f"skip {rel}: source is not a pinned hf:// dataset reference")
                continue
            actual = download(url, dest, expected, opener)
            if actual == expected:
                counts["downloaded"] += 1
                log(f"ok {rel}")
            else:
                counts["mismatch"] += 1
                log(f"MISMATCH {rel}: download had sha256 {actual}, expected {expected}, deleted")
        except (OSError, ValueError) as e:
            counts["failed"] += 1
            log(f"FAILED {rel}: {e}")
    log("  ".join(f"{k}={v}" for k, v in counts.items()))
    return 1 if counts["mismatch"] or counts["failed"] else 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    return fetch(p.parse_args(argv).root.resolve())


if __name__ == "__main__":
    sys.exit(main())
