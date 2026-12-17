#!/usr/bin/env python3
"""Development measurement through the real sandbox stage (gVisor).

    .venv/bin/python tools/dev_sandbox.py [--mode convert|observe] [--labels benign] [--out results.json]

convert: how many files load with torch.load(weights_only=True) and convert to safetensors.
observe: full load under observation; reports what the load did (exec, network, writes, secrets).
Rows whose manifest says label_dispute are skipped unless --include-disputed (their payloads are real).

Every file gets its own intake in a store below the sandbox's allowed root and goes through the
real sandbox stage (gVisor, no network). The model is only ever loaded inside the sandbox.
Development data only; this never touches data/heldout/.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
from collections import Counter
from pathlib import Path

from modgate.audit import AuditLog
from modgate.intake import intake
from modgate.registry import Registry
from modgate.sandbox.base import MODES
from modgate.sandbox.gvisor import GVisorBackend
from modgate.sandbox.stage import run_stage
from modgate.signals import Severity
from modgate.store import Store
from modgate.util import sha256_file

ROOT = Path(__file__).resolve().parents[1]


def remove_tree(path: Path) -> None:
    """Quarantine copies are read-only on purpose; make directories writable before deleting."""
    for root, dirs, _ in os.walk(path):
        os.chmod(root, 0o700)
        for d in dirs:
            if not os.path.islink(os.path.join(root, d)):
                os.chmod(os.path.join(root, d), 0o700)
    shutil.rmtree(path)


def classify(report: dict | None) -> tuple[str, str]:
    """(outcome, detail): detail is the blocked global or the failure kind."""
    if report is None:
        return "no_report", ""
    status = report.get("status", "?")
    if status == "load_failed":
        return "load_failed", (report.get("blocked_global") or report.get("missing_module")
                               or report.get("kind") or "?")
    if status == "loaded":
        return "loaded", report.get("result_type") or ""
    if status == "not_tensors":
        return "not_tensors", ", ".join(report.get("non_tensor_leaves", [])[:2])
    return status, ""


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--mode", choices=MODES, default="convert")
    p.add_argument("--labels", nargs="+", default=["benign"])
    p.add_argument("--include-disputed", action="store_true")
    p.add_argument("--timeout", type=int, default=60, help="seconds per file")
    p.add_argument("--store", type=Path, default=ROOT / "modgate-store" / "dev-sandbox")
    p.add_argument("--out", type=Path)
    p.add_argument("--limit", type=int)
    args = p.parse_args(argv)
    with open(ROOT / "data" / "dev" / "MANIFEST.tsv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    rows = [r for r in rows if r["label"] in args.labels and not (r.get("notes") or "").startswith("excluded:")]
    if not args.include_disputed:
        rows = [r for r in rows if not (r.get("label_dispute") or "").strip()]
    rows = rows[: args.limit] if args.limit else rows
    if args.store.exists():
        remove_tree(args.store)
    backend, results = GVisorBackend(), []
    for i, row in enumerate(rows, 1):
        path = ROOT / row["path"]
        if not path.is_file() or sha256_file(path) != row["sha256"].lower():
            print(f"error: missing or wrong hash: {row['path']} (run tools/fetch_devset.py)")
            return 1
        store = Store(args.store / f"{i:03d}").ensure()
        reg, audit = Registry(store.db), AuditLog(store.audit)
        iid = intake(store, reg, audit, path).id
        res = run_stage(store, reg, audit, iid, backend, mode=args.mode, timeout_s=args.timeout)
        run = reg.query("SELECT * FROM sandbox_runs WHERE intake_id = ?", (iid,))
        report = json.loads(run[0]["report"]) if run and run[0]["report"] else None
        outcome, detail = classify(report)
        crit = sorted({s.kind for s in res.signals if s.severity is Severity.CRITICAL})
        susp = sorted({s.kind for s in res.signals if s.severity is Severity.SUSPICIOUS})
        err = sorted({s.kind for s in res.signals if s.severity is Severity.ERROR})
        results.append({"path": row["path"], "label": row["label"], "bytes": path.stat().st_size,
                        "outcome": outcome, "detail": detail, "critical": crit, "suspicious": susp, "error": err,
                        "runsc": run[0]["runsc_version"] if run else None,
                        "duration_ms": run[0]["duration_ms"] if run else None,
                        "error_text": (report or {}).get("error", "")[:300]})
        reg.close()
        print(f"[{i}/{len(rows)}] {row['label']:<9} {outcome:<12} {detail[:60]:<60} {path.name}", flush=True)

    for label in args.labels:
        sub = [r for r in results if r["label"] == label]
        print(f"\n##### {label}: {len(sub)} files")
        for k, v in Counter(r["outcome"] for r in sub).most_common():
            print(f"  {k:<14}{v:>4}")
        blocked = Counter(r["detail"] for r in sub if r["outcome"] == "load_failed")
        if blocked:
            print("  load_failed by blocked global / kind:")
            for k, v in blocked.most_common():
                print(f"    {v:>3}  {k}")
        flagged = [r for r in sub if r["critical"] or r["error"]]
        print(f"  behaviour CRITICAL or ERROR signals: {len(flagged)}")
        for r in flagged:
            print(f"    {r['path']}  critical={r['critical']} error={r['error']}")
    if args.out:
        args.out.write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
