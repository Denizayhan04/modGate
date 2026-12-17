#!/usr/bin/env python3
"""Select (and later fetch) the interim test set. Rules: data/interim/SELECTION.md (written first, then applied).

    python tools/select_interim.py plan             # list the pinned dataset dirs (metadata only), allocate, order
    python tools/select_interim.py fetch            # download in selection order, hash, write MANIFEST.tsv

Stdlib only. Files are written as opaque bytes and never opened by anything else: no modgate scanner, no
format detection, no pickletools. Only the SHA-256 and the size are computed. ``plan`` downloads nothing.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
SEED = "20261227"
MAX_BYTES = 50_000_000
TRAIN_CAP = 5
SOURCES = {
    "benign": {"repo": "HFscanner1231/pickle-curated", "rev": "894a07e191fb610448745d719fcde9ba7aaaec76",
               "dir": "files/benign", "target": 120},
    "malicious": {"repo": "HFscanner1231/pickle-picklecloak", "rev": "1b2f9de55905e67283c713a7550e48f1459e3c22",
                  "dir": "files/malicious", "target": 60},
}
SOURCE_RE = re.compile(r"^hf://datasets/(?P<repo>[\w.-]+/[\w.-]+)@(?P<rev>[0-9a-f]{40})/(?P<path>.+)$")
HELDOUT_HASHES = ROOT / "data" / "heldout_hashes.txt"      # a hash list; data/heldout/ itself is never read
CHUNK = 1 << 20


# --- pure rules (tested) ---------------------------------------------------------------------------------

def stratum(path: str) -> str:
    name = PurePosixPath(path).name.lower()
    if re.fullmatch(r"(\d+_)?training_args.*\.bin", name):
        return "training_args.bin"
    suffix = PurePosixPath(name).suffix
    return suffix[1:] if suffix else "none"


def capacities(candidates: list[str]) -> dict[str, int]:
    cap: dict[str, int] = {}
    for p in candidates:
        cap[stratum(p)] = cap.get(stratum(p), 0) + 1
    if "training_args.bin" in cap:
        cap["training_args.bin"] = min(TRAIN_CAP, cap["training_args.bin"])
    return cap


def allocate(capacity: dict[str, int], n: int) -> dict[str, int]:
    """Max-min fair split of ``n`` over strata (SELECTION.md, "Dengeleme")."""
    quota = {s: 0 for s in capacity}
    active = {s: c for s, c in capacity.items() if c > 0}
    remaining = n
    while active and remaining > 0:
        pay = remaining // len(active)
        small = sorted(s for s, c in active.items() if c <= pay)
        if not small:
            break
        for s in small:
            quota[s] = active.pop(s)
            remaining -= quota[s]
    if active and remaining > 0:
        pay = remaining // len(active)
        extra = remaining - pay * len(active)
        for s in sorted(active):
            quota[s] = pay + (1 if extra > 0 else 0)
            extra -= 1 if extra > 0 else 0
    return quota


def selection_order(candidates: list[str], label: str, strat: str) -> list[str]:
    """Deterministic order in which one stratum's candidates are taken."""
    paths = sorted(p for p in candidates if stratum(p) == strat)
    random.Random(f"{SEED}:{label}:{strat}").shuffle(paths)
    return paths


def build_plan(listing: dict[str, list[dict]], dev_paths: set[str]) -> dict:
    """``listing``: label -> [{"path", "size"}]; returns the per-stratum quotas and orders."""
    plan: dict = {"seed": SEED, "max_bytes": MAX_BYTES, "labels": {}}
    for label, files in listing.items():
        eligible = [f for f in files if 0 < f["size"] <= MAX_BYTES and f["path"] not in dev_paths]
        sizes = {f["path"]: f["size"] for f in eligible}
        cap = capacities(list(sizes))
        quota = allocate(cap, SOURCES[label]["target"])
        strata = {}
        for s in sorted(cap):
            order = selection_order(list(sizes), label, s)
            strata[s] = {"candidates": sum(1 for p in sizes if stratum(p) == s), "capacity": cap[s],
                         "quota": quota[s], "order": order}
        plan["labels"][label] = {"listed": len(files), "eligible": len(eligible), "sizes": sizes,
                                 "target": SOURCES[label]["target"], "strata": strata,
                                 "shortfall": max(0, SOURCES[label]["target"] - sum(quota.values()))}
    return plan


def take(order: list[str], quota: int, fetch_one) -> list[tuple[str, str, int]]:
    """Walk ``order``; ``fetch_one(path)`` returns (sha256, size) or None to skip a collision."""
    got = []
    for p in order:
        if len(got) >= quota:
            break
        r = fetch_one(p)
        if r is not None:
            got.append((p, *r))
    return got


# --- network -------------------------------------------------------------------------------------------

def http(url: str):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "select-interim"}), timeout=120)


def list_dir(repo: str, rev: str, directory: str, opener=http) -> list[dict]:
    """File entries of one dataset directory at a pinned revision (HF tree API, paginated, metadata only)."""
    url = (f"https://huggingface.co/api/datasets/{repo}/tree/{rev}/{urllib.parse.quote(directory)}"
           f"?recursive=true&limit=1000")
    out: list[dict] = []
    while url:
        with opener(url) as r:
            out += [{"path": e["path"], "size": e.get("size", 0)} for e in json.load(r) if e.get("type") == "file"]
            link = r.headers.get("Link", "") if hasattr(r, "headers") else ""
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        url = m.group(1) if m else None
    return out


def dev_state() -> tuple[set[str], set[str]]:
    paths, hashes = set(), set()
    with open(ROOT / "data" / "dev" / "MANIFEST.tsv", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
            hashes.add(row["sha256"].lower())
            m = SOURCE_RE.match(row["source"])
            if m:
                paths.add(m["path"])
    return paths, hashes


def heldout_hashes() -> set[str]:
    if not HELDOUT_HASHES.is_file():
        return set()
    return {ln.split()[0].lower() for ln in HELDOUT_HASHES.read_text().splitlines() if ln.strip()}


def cmd_plan(args) -> int:
    dev_paths, _ = dev_state()
    listing = {label: list_dir(s["repo"], s["rev"], s["dir"]) for label, s in SOURCES.items()}
    plan = build_plan(listing, dev_paths)
    out = args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(plan, indent=1, sort_keys=True), encoding="utf-8")
    grand = 0
    print(f"heldout_hashes.txt: {'present' if HELDOUT_HASHES.is_file() else 'absent'}   seed {SEED}")
    for label, lp in plan["labels"].items():
        print(f"\n== {label}: listed {lp['listed']}, eligible {lp['eligible']}, target {lp['target']}, "
              f"shortfall {lp['shortfall']}")
        print(f"   {'stratum':<20}{'candidates':>11}{'capacity':>10}{'quota':>7}{'first-quota MB':>16}")
        total = 0
        for s, v in lp["strata"].items():
            mb = sum(lp["sizes"][p] for p in v["order"][: v["quota"]]) / 1e6
            total += mb
            print(f"   {s:<20}{v['candidates']:>11}{v['capacity']:>10}{v['quota']:>7}{mb:>16.1f}")
        print(f"   total (first-quota files, before collision replacements): {total:.1f} MB")
        grand += total
    print(f"\nall labels: about {grand:.1f} MB to download; plan written to {out}")
    return 0


def cmd_fetch(args) -> int:
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    _, dev_hashes = dev_state()
    banned = dev_hashes | heldout_hashes()
    seen: set[str] = set()
    rows = []
    for label, lp in plan["labels"].items():
        src = SOURCES[label]
        dataset = src["repo"].split("/")[1]
        for strat, v in lp["strata"].items():
            def fetch_one(path: str, label=label, src=src, dataset=dataset):
                dest = ROOT / "data" / "interim" / "safepickle" / dataset / path
                url = (f"https://huggingface.co/datasets/{src['repo']}/resolve/{src['rev']}/"
                       f"{urllib.parse.quote(path)}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                part = dest.with_name(dest.name + ".part")
                h, size = hashlib.sha256(), 0
                try:
                    with http(url) as r, open(part, "wb") as out:
                        while buf := r.read(CHUNK):
                            h.update(buf)
                            size += len(buf)
                            if size > plan["max_bytes"]:
                                raise ValueError("larger than the size limit")
                            out.write(buf)
                    digest = h.hexdigest()
                    if digest in banned or digest in seen:
                        print(f"skip {path}: sha256 collision ({'dev/heldout' if digest in banned else 'interim'})")
                        return None
                    os.chmod(part, 0o444)
                    os.replace(part, dest)
                finally:
                    part.unlink(missing_ok=True)
                seen.add(digest)
                print(f"ok {label:<9} {strat:<18} {path}  {size} bytes")
                return digest, size

            for path, digest, size in take(v["order"], v["quota"], fetch_one):
                rows.append((digest, label, f"hf://datasets/{src['repo']}@{src['rev']}/{path}",
                             f"data/interim/safepickle/{dataset}/{path}", ""))
    rows.sort(key=lambda r: (r[1], r[3]))
    mf = ROOT / "data" / "interim" / "MANIFEST.tsv"
    with open(mf, "w", encoding="utf-8", newline="") as f:
        f.write("sha256\tlabel\tsource\tpath\tnotes\tlabel_dispute\n")
        for r in rows:
            f.write("\t".join(r) + "\t\n")
    got = {lb: sum(1 for r in rows if r[1] == lb) for lb in plan["labels"]}
    print(f"\nwrote {mf}: {got}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("plan")
    s.add_argument("--out", type=Path, default=ROOT / "data" / "interim" / "PLAN.json")
    s.set_defaults(func=cmd_plan)
    s = sub.add_parser("fetch")
    s.add_argument("--plan", type=Path, default=ROOT / "data" / "interim" / "PLAN.json")
    s.set_defaults(func=cmd_fetch)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
