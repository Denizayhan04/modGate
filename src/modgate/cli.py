"""ModGate command line.

Exit codes: 0 ok, 1 error, 3 rejected (at intake or by `decide`), 4 verification failed,
5 `decide` needs dynamic analysis (not releasable yet).
`scan` exits 4 when the quarantined copy fails verification, either before scanning
(scan stopped) or after it (changed during the scan).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from .audit import AuditLog
from .convert import ConvertStateError, finalize
from .decide import DecisionStateError, PolicyError, Verdict, decide
from .intake import IntakeError, intake, verify
from .registry import Registry, Status, TransitionError
from .sandbox.base import MODES as SANDBOX_MODES
from .sandbox.stage import SandboxStateError, run_stage
from .sign import SignError, SignStateError
from .signals import Severity, load_with_stage
from .static.runner import ScanStateError, scan
from .store import Store

EXIT_OK, EXIT_ERR, EXIT_REJECTED, EXIT_VERIFY, EXIT_NEEDS_DYNAMIC = 0, 1, 3, 4, 5


def _human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _open(store_path: str):
    store = Store(store_path).ensure()
    return store, Registry(store.db), AuditLog(store.audit)


def cmd_intake(args) -> int:
    store, reg, audit = _open(args.store)
    try:
        res = intake(store, reg, audit, args.path, source=args.source,
                     submitter=args.submitter or getpass.getuser(),
                     max_bytes=int(args.max_gb * 1024**3))
    except IntakeError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    if args.json:
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"{res.id}  {res.status}  risk={res.max_risk}  "
              f"{res.file_count} files, {_human(res.total_bytes)}")
        print(f"manifest sha256: {res.manifest_digest}")
        for f in res.files:
            note = f"  ({f.note})" if f.note else ""
            print(f"  [{f.risk:>7}] {f.format:<14} {f.path}{note}")
        for w in res.warnings:
            print(f"warning: {w}", file=sys.stderr)
    return EXIT_REJECTED if res.status == Status.REJECTED.value else EXIT_OK


def cmd_list(args) -> int:
    _, reg, _ = _open(args.store)
    rows = reg.list(Status(args.status) if args.status else None)
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return EXIT_OK
    for r in rows:
        print(f"{r['id']}  {r['status']:<11} risk={r['max_risk']:<7} "
              f"{r['file_count']:>4} files {_human(r['total_bytes']):>9}  {r['original_name']}")
    return EXIT_OK


def cmd_show(args) -> int:
    _, reg, _ = _open(args.store)
    row = reg.get(args.id)
    if row is None:
        print(f"error: unknown intake {args.id}", file=sys.stderr)
        return EXIT_ERR
    data = {**row, "files": reg.files(args.id), "history": reg.history(args.id)}
    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return EXIT_OK
    for k in ("id", "status", "received_at", "original_name", "source", "submitter",
              "max_risk", "file_count", "total_bytes", "manifest_digest"):
        print(f"{k:>16}: {row[k]}")
    print("files:")
    for f in data["files"]:
        note = f"  ({f['note']})" if f["note"] else ""
        print(f"  [{f['risk']:>7}] {f['format']:<14} {f['sha256'][:16]}…  {f['path']}{note}")
    print("history:")
    for h in data["history"]:
        print(f"  {h['at']}  {h['from_status'] or '-':>11} -> {h['to_status']:<11} "
              f"by {h['actor']}" + (f": {h['reason']}" if h["reason"] else ""))
    return EXIT_OK


def cmd_verify(args) -> int:
    store, reg, audit = _open(args.store)
    try:
        problems = verify(store, reg, args.id)
    except IntakeError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    audit.append("verify", {"id": args.id, "ok": not problems, "problems": problems})
    if problems:
        for p in problems:
            print(f"FAIL {p}")
        return EXIT_VERIFY
    print(f"OK {args.id}: quarantined copy matches the registry")
    return EXIT_OK


def _print_signals(rows) -> None:
    for stage, sg in rows:
        if sg.severity is Severity.INFO and sg.kind not in ("skipped_safe_format",):
            continue
        ev = json.dumps(sg.evidence, ensure_ascii=False, sort_keys=True)
        print(f"  [{sg.severity.value:>10}] {stage}:{sg.source} {sg.file or '-'} {sg.kind} {ev[:160]}")


def cmd_scan(args) -> int:
    store, reg, audit = _open(args.store)
    try:
        res = scan(store, reg, audit, args.id, normalize=not args.no_normalize)
    except (IntakeError, ScanStateError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    counts = res.counts()
    summary = "  ".join(f"{k}={v}" for k, v in counts.items())
    if not res.verified:
        print(f"FAIL {args.id}: verification failed, scan stopped ({summary})")
        _print_signals((("static", s) for s in res.signals))
        return EXIT_VERIFY
    if res.tampered:
        print(f"FAIL {args.id}: quarantined copy changed during the scan ({summary})")
        _print_signals((("static", s) for s in res.signals))
        return EXIT_VERIFY
    print(f"{args.id}: static scan done in {res.duration_ms} ms  {summary}")
    _print_signals((("static", s) for s in res.signals))
    return EXIT_OK


def cmd_sandbox(args) -> int:
    from .sandbox.gvisor import GVisorBackend
    store, reg, audit = _open(args.store)
    try:
        res = run_stage(store, reg, audit, args.id, GVisorBackend(), mode=args.mode, timeout_s=args.timeout)
    except (IntakeError, SandboxStateError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    summary = "  ".join(f"{k}={v}" for k, v in res.counts().items())
    if not res.verified or res.tampered:
        print(f"FAIL {args.id}: quarantine verification failed ({summary})")
        _print_signals((("sandbox", s) for s in res.signals))
        return EXIT_VERIFY
    print(f"{args.id}: sandbox ({args.mode}) done in {res.duration_ms} ms  {summary}")
    _print_signals((("sandbox", s) for s in res.signals))
    return EXIT_OK


def cmd_convert(args) -> int:
    store, reg, audit = _open(args.store)
    try:
        res = finalize(store, reg, audit, args.id)
    except (IntakeError, ConvertStateError, TransitionError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    if not res.ok:
        print(f"{args.id}: REJECTED (conversion could not be verified)")
        for p in res.problems:
            print(f"  {p}")
        return EXIT_REJECTED
    print(f"{args.id}: conversion verified, status SIGNING")
    for o in res.outputs:
        print(f"  {o['path']} -> {o['output_path']}  sha256 {o['output_sha256'][:16]}  {o['tensor_count']} tensors")
    for p in res.passthrough:
        print(f"  {p} (already safe, unchanged)")
    return EXIT_OK


def _key_paths(args) -> tuple[Path, Path]:
    base = Path(os.environ.get("MODGATE_SIGNING_DIR") or Path.home() / ".config" / "modgate" / "signing")
    priv = Path(args.key) if getattr(args, "key", None) else base / "signing.key"
    pub = Path(args.public_key) if getattr(args, "public_key", None) else (
        priv.with_suffix(".pub") if getattr(args, "key", None) else base / "signing.pub")
    return priv, pub


def cmd_keygen(args) -> int:
    from .sign import ModelSigningTool, SignToolError
    priv, pub = _key_paths(args)
    try:
        ModelSigningTool().keygen(priv, pub)
    except SignToolError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    print(f"private key {priv} (mode 0600, keep it off the shared store)\npublic key  {pub}")
    return EXIT_OK


def cmd_sign(args) -> int:
    from .sign import ModelSigningTool, sign
    store, reg, audit = _open(args.store)
    priv, pub = _key_paths(args)
    try:
        res = sign(store, reg, audit, args.id, ModelSigningTool(), priv, pub)
    except (IntakeError, SignStateError, SignError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    print(f"{args.id}: signed with {res.tool}")
    print(f"  release     {res.release}\n  signature   {res.signature}\n  attestation sha256 {res.attestation_sha256}")
    for f in res.files:
        print(f"  {f}")
    return EXIT_OK


def cmd_verify_signature(args) -> int:
    from .sign import ModelSigningTool, verify_signature
    store, reg, audit = _open(args.store)
    _, pub = _key_paths(args)
    try:
        res = verify_signature(store, reg, audit, args.id, ModelSigningTool(), pub)
    except IntakeError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    if not res.ok:
        for p in res.problems:
            print(f"FAIL {p}")
        return EXIT_VERIFY
    print(f"OK {args.id}: signature, attestation and audit anchor verified")
    return EXIT_OK


def cmd_bench(args) -> int:
    from .bench import SANDBOX_SYSTEMS, SYSTEMS, BenchError, render, run_bench, write_results
    backend = None
    if args.sandbox:
        from .sandbox.gvisor import GVisorBackend
        backend = GVisorBackend()
    systems = tuple(args.systems.split(",")) if args.systems else tuple(
        s for s in SYSTEMS if backend is not None or s not in SANDBOX_SYSTEMS)
    try:
        report = run_bench(Path(args.dataset), systems=systems, backend=backend, limit=args.limit, final=args.final,
                           sandbox_timeout=args.timeout, memory_mb=args.memory_mb,
                           tmp_root=Path(args.tmp_dir) if args.tmp_dir else (
                               Path("modgate-store") / "bench" if backend is not None else None))
    except BenchError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    out = Path(args.out) if args.out else Path("bench-results") / (
        f"{Path(args.dataset).resolve().name}-{report['meta']['created'].replace(':', '')}")
    js, md = write_results(report, out)
    print("\n" + render(report))
    print(f"results: {js}\n         {md}")
    return EXIT_OK


def cmd_signals(args) -> int:
    _, reg, _ = _open(args.store)
    if reg.get(args.id) is None:
        print(f"error: unknown intake {args.id}", file=sys.stderr)
        return EXIT_ERR
    rows = load_with_stage(reg, args.id)
    if args.json:
        print(json.dumps([{"stage": st, **sg.to_dict()} for st, sg in rows], indent=2, ensure_ascii=False))
        return EXIT_OK
    for stage, sg in rows:
        ev = json.dumps(sg.evidence, ensure_ascii=False, sort_keys=True)
        print(f"{sg.severity.value:<10} {stage:<8} {sg.source:<22} {sg.file or '-':<24} {sg.kind}  {ev[:200]}")
    return EXIT_OK


def cmd_decide(args) -> int:
    store, reg, audit = _open(args.store)
    try:
        d = decide(store, reg, audit, args.id)
    except (DecisionStateError, PolicyError, IntakeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    if args.json:
        print(json.dumps(d.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"{args.id}: {d.verdict.value}  (mode {d.mode}, policy {d.policy_version} {d.policy_sha256[:12]})")
        for reason in d.reasons:
            print(f"  {reason}")
        for f in d.files:
            print(f"  [{f.verdict.value:>13}] {f.path}  {'; '.join(f.reasons)[:200]}")
    return {Verdict.REJECT: EXIT_REJECTED, Verdict.NEEDS_DYNAMIC: EXIT_NEEDS_DYNAMIC}.get(d.verdict, EXIT_OK)


def cmd_audit_verify(args) -> int:
    store = Store(args.store)
    problems = AuditLog(store.audit).verify()
    if problems:
        for p in problems:
            print(f"FAIL {p}")
        return EXIT_VERIFY
    print("OK audit chain intact")
    return EXIT_OK


def cmd_reject(args) -> int:
    _, reg, audit = _open(args.store)
    try:
        old = reg.set_status(args.id, Status.REJECTED, args.actor, args.reason)
    except (KeyError, TransitionError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERR
    audit.append("status", {"id": args.id, "from": old.value, "to": "REJECTED",
                            "actor": args.actor, "reason": args.reason})
    print(f"{args.id}: {old.value} -> REJECTED")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="modgate", description="ModGate (Model Gümrüğü) - model intake gate")
    p.add_argument("--store", default=os.environ.get("MODGATE_STORE", "./modgate-store"),
                   help="store directory (env MODGATE_STORE, default ./modgate-store)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("intake", help="quarantine and register a model file or directory")
    s.add_argument("path")
    s.add_argument("--source", help="where the model came from (e.g. hf://org/name@rev)")
    s.add_argument("--submitter", help="who submitted it (default: current user)")
    s.add_argument("--max-gb", type=float, default=500.0, help="size limit in GiB (default 500)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_intake)

    s = sub.add_parser("list", help="list intakes")
    s.add_argument("--status", choices=[x.value for x in Status])
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("show", help="show one intake with files and history")
    s.add_argument("id")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_show)

    s = sub.add_parser("verify", help="re-hash a quarantined copy against the registry")
    s.add_argument("id")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("scan", help="run the static stage on a quarantined intake")
    s.add_argument("id")
    s.add_argument("--no-normalize", action="store_true",
                   help="give scanners the original file name (vanilla runs, for benchmarking)")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("sandbox", help="run the sandbox stage (gVisor) on a quarantined intake")
    s.add_argument("id")
    s.add_argument("--mode", choices=SANDBOX_MODES, default="convert")
    s.add_argument("--timeout", type=int, default=300)
    s.set_defaults(func=cmd_sandbox)

    s = sub.add_parser("convert", help="verify the stored safetensors conversion and move CONVERTING -> SIGNING")
    s.add_argument("id")
    s.set_defaults(func=cmd_convert)

    s = sub.add_parser("bench", help="benchmark ModGate and the four scanners (vanilla) on a labelled dataset")
    s.add_argument("--dataset", required=True, help="directory with MANIFEST.tsv (e.g. data/dev)")
    s.add_argument("--out", help="result directory (default bench-results/<dataset>-<time>)")
    s.add_argument("--systems", help="comma list: modgate:gate-static,modgate:gate,modgate:detector,"
                                     "modgate:detector-static,modgate:detector-dynamic,picklescan,modelscan,fickling,"
                                     "modelaudit (default: all; the gVisor ones only with --sandbox)")
    s.add_argument("--sandbox", action="store_true",
                   help="also run the gVisor stages: convert (modgate:gate) and observe (modgate:detector*)")
    s.add_argument("--memory-mb", type=int, default=2048,
                   help="sandbox memory limit per file in MiB (default 2048, at most 12288)")
    s.add_argument("--timeout", type=int, default=120, help="per-file sandbox timeout in seconds")
    s.add_argument("--limit", type=int, help="only the first N manifest rows")
    s.add_argument("--tmp-dir", help="where the throwaway stores go (default with --sandbox: ./modgate-store/bench, "
                                     "which the sandbox wrapper accepts)")
    s.add_argument("--final", action="store_true", help="allow a final test set (also needs policy frozen: true)")
    s.set_defaults(func=cmd_bench)

    s = sub.add_parser("keygen", help="create the ECDSA P-256 signing key pair (default ~/.config/modgate/signing/)")
    s.add_argument("--key", help="private key path (public key: same name with .pub)")
    s.set_defaults(func=cmd_keygen)

    s = sub.add_parser("sign", help="build the release directory + attestation and sign it (status SIGNING)")
    s.add_argument("id")
    s.add_argument("--key", help="private key (default $MODGATE_SIGNING_DIR/signing.key)")
    s.add_argument("--public-key", dest="public_key")
    s.set_defaults(func=cmd_sign)

    s = sub.add_parser("verify-signature", help="verify the signature, attestation and audit anchor of a signed intake")
    s.add_argument("id")
    s.add_argument("--key", help="private key path; its .pub sibling is used")
    s.add_argument("--public-key", dest="public_key")
    s.set_defaults(func=cmd_verify_signature)

    s = sub.add_parser("signals", help="show the signals recorded for an intake")
    s.add_argument("id")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_signals)

    s = sub.add_parser("decide", help="turn the signals of a scanned intake into a verdict")
    s.add_argument("id")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_decide)

    s = sub.add_parser("audit-verify", help="check the audit log hash chain")
    s.set_defaults(func=cmd_audit_verify)

    s = sub.add_parser("reject", help="manually reject an intake")
    s.add_argument("id")
    s.add_argument("--reason", required=True)
    s.add_argument("--actor", default=getpass.getuser())
    s.set_defaults(func=cmd_reject)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
