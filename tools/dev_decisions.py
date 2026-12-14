#!/usr/bin/env python3
"""Development measurement: verdict counts per label over data/dev/MANIFEST.tsv.

    .venv/bin/python tools/dev_decisions.py [--out results.json]

Each file gets its own intake in a throwaway store, is scanned by all analyzers and is
evaluated under three policies without changing any state. Files are never deserialized.
Development data only; this never touches data/heldout/.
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
COLUMNS = [Verdict.REJECT, Verdict.NEEDS_DYNAMIC, Verdict.CONVERT_ONLY, Verdict.ACCEPT]


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", type=Path, help="write per-file results as JSON")
    args = p.parse_args(argv)
    with open(ROOT / "data" / "dev" / "MANIFEST.tsv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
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
            res = {"path": row["path"], "label": row["label"], "format": reg.files(iid)[0]["format"],
                   "verdicts": {}, "reasons": {}}
            if reg.get(iid)["status"] == "REJECTED":
                raise RuntimeError(f"unexpected rejection at intake: {row['path']}")
            scan(store, reg, audit, iid)
            staged = signals.load_with_stage(reg, iid)
            for name, policy in policies.items():
                d = evaluate(reg.files(iid), staged, [], policy)
                res["verdicts"][name] = d.verdict.value
                res["reasons"][name] = d.reasons + d.files[0].reasons
            results.append(res)
            reg.close()
            print(f"[{i}/{len(rows)}] {res['label']:<9} {res['verdicts']['full']:<13} {path.name}", flush=True)

    labels = sorted({r["label"] for r in results})
    for name, policy in policies.items():
        print(f"\n{name}  (policy {policy.version} {policy.sha256[:12]})")
        print(f"{'label':<10}" + "".join(f"{v.value:>15}" for v in COLUMNS) + f"{'total':>8}")
        for label in labels:
            c = Counter(r["verdicts"][name] for r in results if r["label"] == label)
            print(f"{label:<10}" + "".join(f"{c[v.value]:>15}" for v in COLUMNS) + f"{sum(c.values()):>8}")
    if args.out:
        args.out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
