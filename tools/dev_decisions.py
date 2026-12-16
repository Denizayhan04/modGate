#!/usr/bin/env python3
"""Development measurement: verdict counts per label over data/dev/MANIFEST.tsv.

    .venv/bin/python tools/dev_decisions.py [--out results.json]

Each file gets its own intake in a throwaway store, is scanned by all analyzers and is
evaluated under three policies without changing any state. Files are never deserialized.
Development data only; this never touches data/heldout/.

Two sets of tables: with the dataset's original labels, and with disputed labels corrected.
The manifest column ``label_dispute`` is ``<proposed label>: <evidence>``; ``label`` is never edited.
"""
from __future__ import annotations

import argparse
import csv
import json
import tempfile
from collections import Counter
from pathlib import Path

from modgate import signals
from modgate.audit import AuditLog
from modgate.decide import Verdict, evaluate, load_policy
from modgate.intake import intake
from modgate.registry import Registry
from modgate.static.runner import scan
from modgate.store import Store
from modgate.util import sha256_file

ROOT = Path(__file__).resolve().parents[1]
POLICIES = {
    "full": {"mode": "full"},
    "static_only/REJECT": {"mode": "static_only", "static_only_needs_dynamic": "REJECT"},
    "static_only/CONVERT_ONLY": {"mode": "static_only", "static_only_needs_dynamic": "CONVERT_ONLY"},
}
# REJECT is split: "detected" = CRITICAL from a source with reject authority (opcode, sandbox);
# "fail-closed" = refused without a detection (error, no coverage, out-of-scope format, anomaly);
# "by-mode" = only the static_only substitution for NEEDS_DYNAMIC.
DETECTED, FAIL_CLOSED, BY_MODE = "REJ:detected", "REJ:fail-closed", "REJ:by-mode"
COLUMNS = [DETECTED, FAIL_CLOSED, BY_MODE, Verdict.NEEDS_DYNAMIC.value, Verdict.CONVERT_ONLY.value,
           Verdict.ACCEPT.value]


def outcome(decision) -> str:
    """The table column of a single-file decision."""
    if decision.verdict is not Verdict.REJECT:
        return decision.verdict.value
    if any(f.block_hash for f in decision.files):       # set exactly for authoritative CRITICAL
        return DETECTED
    if not decision.reasons and all("static_only mode" in f.reasons for f in decision.files):
        return BY_MODE
    return FAIL_CLOSED


def corrected_label(row: dict) -> str:
    """The proposed label of a disputed row, else the original one."""
    dispute = (row.get("label_dispute") or "").strip()
    return dispute.partition(":")[0].strip() if dispute else row["label"]


def table(results: list[dict], policy: str, label_key: str) -> str:
    lines = [f"{'label':<10}" + "".join(f"{c:>17}" for c in COLUMNS) + f"{'total':>8}"]
    for label in sorted({r[label_key] for r in results}):
        c = Counter(r["outcomes"][policy] for r in results if r[label_key] == label)
        lines.append(f"{label:<10}" + "".join(f"{c[col]:>17}" for col in COLUMNS) + f"{sum(c.values()):>8}")
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", type=Path, help="write per-file results as JSON")
    args = p.parse_args(argv)
    with open(ROOT / "data" / "dev" / "MANIFEST.tsv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    rows = [r for r in rows if not (r.get("notes") or "").startswith("excluded:")]
    policies = {name: load_policy(**kw) for name, kw in POLICIES.items()}
    results = []
    with tempfile.TemporaryDirectory(prefix="modgate-devset-") as tmp:
        for i, row in enumerate(rows, 1):
            path = ROOT / row["path"]
            if not path.is_file() or sha256_file(path) != row["sha256"].lower():
                print(f"error: missing or wrong hash: {row['path']} (run tools/fetch_devset.py)")
                return 1
            store = Store(Path(tmp) / str(i)).ensure()
            reg, audit = Registry(store.db), AuditLog(store.audit)
            iid = intake(store, reg, audit, path).id
            res = {"path": row["path"], "label": row["label"], "corrected_label": corrected_label(row),
                   "format": reg.files(iid)[0]["format"], "verdicts": {}, "outcomes": {}, "reasons": {}}
            if reg.get(iid)["status"] == "REJECTED":
                raise RuntimeError(f"unexpected rejection at intake: {row['path']}")
            scan(store, reg, audit, iid)
            staged = signals.load_with_stage(reg, iid)
            for name, policy in policies.items():
                d = evaluate(reg.files(iid), staged, [], policy)
                res["verdicts"][name] = d.verdict.value
                res["outcomes"][name] = outcome(d)
                res["reasons"][name] = d.reasons + d.files[0].reasons
            results.append(res)
            reg.close()
            print(f"[{i}/{len(rows)}] {res['label']:<9} {res['verdicts']['full']:<13} {path.name}", flush=True)

    disputed = sum(r["label"] != r["corrected_label"] for r in results)
    for key, title in (("label", "original labels"),
                       ("corrected_label", f"{disputed} disputed labels corrected")):
        print(f"\n##### {title}")
        for name, policy in policies.items():
            print(f"\n{name}  (policy {policy.version} {policy.sha256[:12]})")
            print(table(results, name, key))
    if args.out:
        args.out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
