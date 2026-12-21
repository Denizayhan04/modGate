"""Benchmark mode: ModGate (gate and detector profiles) next to the four scanners run vanilla, on a labelled dataset.

``modgate bench --dataset <dir>`` reads ``<dir>/MANIFEST.tsv`` (columns sha256, label, source, path, notes,
label_dispute), puts each file into a throwaway store, and measures:

* ``modgate:gate-static`` and ``modgate:gate`` (the v1 profile; ``gate-static`` is its static_only ablation): the
  whole static stage (five analyzers, names normalized) and, for
  ``gate``, the gVisor convert run (``--sandbox``). Positive = not released (anything but ACCEPT / CONVERT_ONLY).
  A malicious file counts as *detected* only when a source with reject authority found it; a refusal caused by an
  error, missing coverage or the static_only substitution is a *fail-closed* reject.
* ``modgate:detector``, ``modgate:detector-static``, ``modgate:detector-dynamic`` (the v2 "detector" profile of
  policy.json): positive = alarm = a resolved opcode dangerous_import that is not a code-object constructor
  (static) and/or CRITICAL behaviour in the gVisor *observe* run (dynamic). The observe run is applied to **every**
  file of the profile's ``observe_formats`` (pickle based), not only to those the gate sends to dynamic analysis.
  Nothing else alarms; external-scanner CRITICAL, ERROR, missing coverage, load_failed and code objects are counted in
  separate columns. There is no fail-closed refusal here: ``TP fail-closed`` is always 0. Time = the whole static
  stage (all five analyzers, an upper bound for the opcode-only detector) plus the observe run where it applies.
* ``picklescan``, ``modelscan``, ``fickling``, ``modelaudit``: the tool's own command line on the original file name
  (``--no-normalize``, no wrapper interpretation). Exit code 1 = finding = positive; 0 = clean; anything else (error,
  timeout, nothing scanned) = no result, counted as not positive and not covered.

The final set (any ``data/heldout`` directory, as the dataset or as the path of a manifest row) is refused unless
``--final`` is given **and** policy.json says ``"frozen": true``. Every result file records versions, settings,
policy hash, git commit and dataset hash.
"""
from __future__ import annotations

import csv
import json
import platform
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from ..audit import AuditLog
from ..decide import evaluate, evaluate_detector, load_policy
from ..decide.policy import DEFAULT_PATH as POLICY_PATH
from ..intake import intake
from ..registry import Registry
from ..sandbox.base import DEFAULT_MEMORY_MB, SandboxBackend
from ..sandbox.stage import run_stage
from ..signals import load_with_stage
from ..static.runner import default_analyzers, scan
from ..store import Store
from ..util import sha256_file, utcnow_iso
from .metrics import (
    Observation,
    corrected_label,
    model_level,
    modgate_observation,
    summarize,
    table,
    vanilla_observation,
)

__all__ = ["BenchError", "run_bench", "check_dataset_allowed", "write_results", "render", "SYSTEMS", "VANILLA"]

REPO_ROOT = Path(__file__).resolve().parents[3]
VANILLA = ("picklescan", "modelscan", "fickling", "modelaudit")
GATE, GATE_STATIC = "modgate:gate", "modgate:gate-static"
DETECTOR, DETECTOR_STATIC, DETECTOR_DYNAMIC = "modgate:detector", "modgate:detector-static", "modgate:detector-dynamic"
# the same detector with the stdlib/numpy namespace rule switched on (the rows above always have it off, whatever
# policy.json says, so the two can be compared on one run)
DETECTOR_NS, DETECTOR_NS_STATIC = "modgate:detector+ns", "modgate:detector+ns-static"
DETECTORS = (DETECTOR, DETECTOR_STATIC, DETECTOR_DYNAMIC, DETECTOR_NS, DETECTOR_NS_STATIC)
SYSTEMS = (GATE_STATIC, GATE) + DETECTORS + VANILLA
SANDBOX_SYSTEMS = (GATE, DETECTOR, DETECTOR_DYNAMIC, DETECTOR_NS)      # these need gVisor
DETECTOR_COLUMNS = ("unlisted_core_import", "resource_limit", "external_critical", "error", "coverage_missing",
                    "load_failed", "code_object")
FINAL_SETS = ("heldout",)                     # data/<name>: run once, after the freeze. data/interim was the final set
#                                               of rules v1 (consumed, results/interim-v1); from v2 on it is
#                                               development data (CHANGELOG)
DYNAMIC_STAGES = {"sandbox", "observe"}
CODE_OBJECT_MODULE = "cloudpickle.cloudpickle"   # builds functions from bytecode embedded in the pickle


class BenchError(Exception):
    pass


def check_dataset_allowed(dataset: Path, final: bool, policy_path: Path = POLICY_PATH) -> None:
    """Rule 2 of CLAUDE.md: the held-out set is only run after the rules are frozen."""
    parts = Path(dataset).resolve().parts
    is_final = any(n in parts[i + 1:i + 2] for i, p in enumerate(parts) if p == "data" for n in FINAL_SETS)
    if not is_final:
        return
    frozen = bool(json.loads(Path(policy_path).read_text(encoding="utf-8")).get("frozen"))
    if not (final and frozen):
        raise BenchError(
            f"{dataset} is a final test set: it needs --final and a policy.json with \"frozen\": true "
            f"(frozen={frozen}, --final={final}); refusing to read it")


def _git() -> dict:
    def run(*a):
        r = subprocess.run(["git", *a], capture_output=True, text=True, cwd=REPO_ROOT, check=False)
        return r.stdout.strip() if r.returncode == 0 else None
    return {"commit": run("rev-parse", "HEAD"), "dirty": bool(run("status", "--porcelain"))}


def _rmtree(path: Path) -> None:
    for p in (path, *path.rglob("*")):
        if p.is_dir() and not p.is_symlink():
            p.chmod(0o700)
    shutil.rmtree(path, ignore_errors=True)


def load_manifest(dataset: Path) -> tuple[Path, list[dict]]:
    mf = Path(dataset) / "MANIFEST.tsv"
    if not mf.is_file():
        raise BenchError(f"no MANIFEST.tsv in {dataset}")
    with open(mf, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    rows = [r for r in rows if not (r.get("notes") or "").startswith("excluded:")]
    for r in rows:
        if r["label"] not in ("benign", "malicious"):
            raise BenchError(f"unknown label {r['label']!r} for {r['path']}")
    return mf, rows


@dataclass
class FileResult:
    path: str
    label: str
    corrected_label: str
    format: str
    systems: dict[str, dict]
    executable_code: bool = False
    detector_columns: dict | None = None          # which not-alarm columns the detector saw on this file
    model: str = ""                               # manifest "model" column (optional); default: the file itself


def run_bench(dataset: Path, *, systems: tuple[str, ...] = SYSTEMS, backend: SandboxBackend | None = None,
              analyzers=None, vanilla: dict | None = None, limit: int | None = None, final: bool = False,
              sandbox_timeout: int = 120, memory_mb: int = DEFAULT_MEMORY_MB, tmp_root: Path | None = None,
              log=print) -> dict:
    check_dataset_allowed(dataset, final)
    unknown = [s for s in systems if s not in SYSTEMS]
    if unknown:
        raise BenchError(f"unknown system(s): {', '.join(unknown)}; choose from {', '.join(SYSTEMS)}")
    needs = [s for s in systems if s in SANDBOX_SYSTEMS]
    if needs and backend is None:
        raise BenchError(f"{', '.join(needs)} need the sandbox (pass --sandbox); drop them from --systems to skip")
    mf, rows = load_manifest(dataset)
    for row in rows:                              # a manifest elsewhere must not open the final set unguarded
        check_dataset_allowed(REPO_ROOT / row["path"], final)
    if limit:
        rows = rows[:limit]
    analyzers = default_analyzers() if analyzers is None else analyzers
    vanilla = vanilla if vanilla is not None else {n: cls() for n, cls in _vanilla_classes().items()}
    pol_static = load_policy(mode="static_only")
    pol_full = load_policy(mode="full")
    results: list[FileResult] = []
    if tmp_root is not None:
        Path(tmp_root).mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="modgate-bench-", dir=tmp_root))     # the sandbox wrapper only accepts jobs
    #                                                                          under its allowed_roots
    try:
        for i, row in enumerate(rows, 1):
            path = _resolve(dataset, row["path"])
            if not path.is_file() or sha256_file(path) != row["sha256"].lower():
                raise BenchError(f"missing or wrong hash: {row['path']} (fetch the dataset first)")
            store = Store(root / str(i)).ensure()
            reg, audit = Registry(store.db), AuditLog(store.audit)
            try:
                results.append(_one(store, reg, audit, path, row, systems, analyzers, vanilla, backend,
                                    pol_static, pol_full, sandbox_timeout, memory_mb))
            finally:
                reg.close()
                _rmtree(store.root)
            r = results[-1]
            log(f"[{i}/{len(rows)}] {r.label:<9} " + " ".join(
                f"{n.split(':')[-1][:6]}={'P' if o['positive'] else '-'}" for n, o in r.systems.items())
                + f"  {Path(row['path']).name}")
    finally:
        _rmtree(root)
    return _report(dataset, mf, rows, results, systems, analyzers, vanilla, backend, pol_full, limit, memory_mb,
                   sandbox_timeout)


def _vanilla_classes() -> dict:
    from ..static.fickling import FicklingScanner
    from ..static.modelaudit import ModelAuditScanner
    from ..static.modelscan import ModelScanScanner
    from ..static.picklescan import PickleScanScanner
    return {"picklescan": PickleScanScanner, "modelscan": ModelScanScanner, "fickling": FicklingScanner,
            "modelaudit": ModelAuditScanner}


def _resolve(dataset: Path, rel: str) -> Path:
    for base in (REPO_ROOT, Path(dataset).resolve().parents[1], Path(dataset).resolve()):
        if (base / rel).is_file():
            return base / rel
    return REPO_ROOT / rel


def _one(store, reg, audit, path, row, systems, analyzers, vanilla, backend, pol_static, pol_full, sb_timeout,
         memory_mb=DEFAULT_MEMORY_MB):
    iid = intake(store, reg, audit, path).id
    f = reg.files(iid)[0]
    out: dict[str, dict] = {}
    t0 = time.monotonic()
    scan(store, reg, audit, iid, analyzers=analyzers)
    static_ms = int((time.monotonic() - t0) * 1000)
    staged = load_with_stage(reg, iid)
    static_staged = [(st, s) for st, s in staged if st not in DYNAMIC_STAGES]
    if "modgate:gate-static" in systems:
        d = evaluate(reg.files(iid), static_staged, [], pol_static)
        out["modgate:gate-static"] = _obs(modgate_observation(d, static_ms), d.reasons + d.files[0].reasons)
    if GATE in systems:
        t1 = time.monotonic()
        run_stage(store, reg, audit, iid, backend, mode="convert", timeout_s=sb_timeout, memory_mb=memory_mb)
        total_ms = static_ms + int((time.monotonic() - t1) * 1000)
        d = evaluate(reg.files(iid), load_with_stage(reg, iid), [], pol_full)
        out["modgate:gate"] = _obs(modgate_observation(d, total_ms), d.reasons + d.files[0].reasons)
    columns = None
    if any(s in systems for s in DETECTORS):
        columns = _detector(store, reg, audit, iid, systems, backend, pol_full, static_ms, sb_timeout, memory_mb, out)
    quarantined = store.files_dir(iid) / f["path"]
    for name in VANILLA:
        if name in systems:
            raw = vanilla[name].raw_run(quarantined)
            out[name] = _obs(vanilla_observation(raw, raw.duration_ms), [])
    return FileResult(row["path"], row["label"], corrected_label(row), f["format"], out,
                      carries_executable_code(static_staged), columns, (row.get("model") or "").strip() or row["path"])


def _detector(store, reg, audit, iid, systems, backend, policy, static_ms, sb_timeout, memory_mb, out) -> dict:
    """The three detector rows. The observe run covers every file of the profile's ``observe_formats``."""
    prof = policy.detector
    observe_ms = 0
    if DETECTOR in systems or DETECTOR_DYNAMIC in systems or DETECTOR_NS in systems:
        t = time.monotonic()
        run_stage(store, reg, audit, iid, backend, mode="observe", timeout_s=sb_timeout, memory_mb=memory_mb,
                  only_formats=set(prof.observe_formats))
        observe_ms = int((time.monotonic() - t) * 1000)
    staged = load_with_stage(reg, iid)
    off = replace(policy, detector=prof.with_namespace_rule(False))
    on = replace(policy, detector=prof.with_namespace_rule(True))
    result = evaluate_detector(reg.files(iid), staged, off)
    result_ns = evaluate_detector(reg.files(iid), staged, on)
    for name, res, part, alarm, ms in (
            (DETECTOR_STATIC, result, "static", result.static_alarm, static_ms),
            (DETECTOR_DYNAMIC, result, "dynamic", result.dynamic_alarm, observe_ms),
            (DETECTOR, result, "both", result.alarm, static_ms + observe_ms),
            (DETECTOR_NS_STATIC, result_ns, "static", result_ns.static_alarm, static_ms),
            (DETECTOR_NS, result_ns, "both", result_ns.alarm, static_ms + observe_ms)):
        if name in systems:
            why = [r for f in res.files for r in f.reasons]
            out[name] = _obs(Observation(positive=alarm, detected=alarm, covered=res.covered(part), ms=ms,
                                         outcome="ALARM" if alarm else "no alarm"), why if alarm else [])
    return {c: result.column(c) for c in prof.report_columns}


def carries_executable_code(staged) -> bool:
    """True if every CRITICAL finding of the opcode analyzer is cloudpickle building functions from code objects.
    Only ``opcode`` is looked at: it is the one static source with reject authority; the external scanners' CRITICAL
    counts as SUSPICIOUS in the decision (decide/), so their own opinions about the file do not matter here.

    Such a file is not malicious (cloudpickled training snapshots and fastai learners are common) but it ships
    arbitrary bytecode that no static check can vouch for, so ModGate blocks it. The benchmark reports it apart so
    the false-positive count of "benign" files is not mixed with files that legitimately cannot be released."""
    crit = [s for st, s in staged if s.severity.value == "CRITICAL" and s.source.startswith("opcode@")
            and s.kind == "dangerous_import"]
    return bool(crit) and all(s.evidence.get("module") == CODE_OBJECT_MODULE for s in crit)


def _obs(o: Observation, reasons: list[str]) -> dict:
    d = asdict(o)
    if reasons:
        d["reasons"] = reasons[:6]
    return d


def _report(dataset, mf, rows, results, systems, analyzers, vanilla, backend, policy, limit,
            memory_mb=DEFAULT_MEMORY_MB, sandbox_timeout=120) -> dict:
    tables = {}
    kept = [r for r in results if not (r.label == "benign" and r.executable_code)]
    for key, title, subset in (
            ("label", "original labels", results),
            ("corrected_label", "disputed labels corrected", results),
            ("set_aside", "benign files that carry executable code (cloudpickle code objects) set aside", kept)):
        label = "label" if key == "set_aside" else key
        tables[key] = {"title": title, "systems": {
            s: summarize([(getattr(r, label), Observation(**{k: v for k, v in r.systems[s].items() if k != "reasons"}))
                          for r in subset]) for s in systems}}
    models = {"count": len({r.model for r in results}), "multi_file_models": sum(
        1 for n in {r.model for r in results} if sum(1 for r in results if r.model == n) > 1)}
    for key, title, attr in (("label", "original labels", "label"),
                             ("corrected_label", "disputed labels corrected", "corrected_label")):
        # a model is malicious if any of its files is (original or corrected label); one bad file makes it positive
        tables[f"model_{key}"] = {"title": f"model level, {title}", "systems": {
            s: summarize(model_level([(r.model, getattr(r, attr), Observation(
                **{k: v for k, v in r.systems[s].items() if k != "reasons"})) for r in results])) for s in systems}}
    detector = {}
    if any(s in systems for s in DETECTORS):
        detector = {c: {lab: sum(1 for r in results if r.label == lab and (r.detector_columns or {}).get(c))
                        for lab in ("malicious", "benign")} for c in DETECTOR_COLUMNS}
    return {
        "meta": {
            "created": utcnow_iso(), "dataset": str(dataset), "manifest_sha256": sha256_file(mf), "files": len(results),
            "limit": limit, "git": _git(), "python": platform.python_version(), "platform": platform.platform(),
            "policy": {"version": policy.version, "sha256": policy.sha256, "frozen": json.loads(
                POLICY_PATH.read_text(encoding="utf-8")).get("frozen")},
            "systems": list(systems),
            "modgate_analyzers": {a.name: a.version() for a in analyzers},
            "modgate_settings": {"normalize": True, "static_only_needs_dynamic": policy.static_only_needs_dynamic,
                                 "sandbox_memory_mb": memory_mb, "sandbox_timeout_s": sandbox_timeout,
                                 "detector_observe_formats": list(policy.detector.observe_formats)
                                 if policy.detector else None},
            "vanilla": {n: {"version": vanilla[n].version(), "timeout_s": vanilla[n].timeout, "normalize": False,
                            "positive_exit_code": 1,
                            "command": vanilla[n].build_command(Path("<file>"), Path("<report>"))}
                        for n in VANILLA if n in systems},
            "sandbox": backend.describe() if backend is not None else None,
        },
        "tables": tables,
        "models": models,
        "executable_code_benign": len(results) - len(kept),
        "detector_columns": detector,
        "files": [asdict(r) for r in results],
        "sandbox_failed_files": sum(
            any("sandbox_failed" in x for x in r.systems.get(GATE, {}).get("reasons", ()))
            for r in results),
    }


def render(report: dict) -> str:
    m = report["meta"]
    out = [f"# modgate bench: {m['dataset']}", "",
           f"{m['files']} files, git {str(m['git']['commit'])[:12]}{' (dirty)' if m['git']['dirty'] else ''}, "
           f"policy {m['policy']['version']} {m['policy']['sha256'][:12]} (frozen: {m['policy']['frozen']}), "
           f"manifest {m['manifest_sha256'][:12]}", "",
           "Positive = malicious. ModGate: blocked = anything but ACCEPT/CONVERT_ONLY; vanilla tools: exit code 1.",
           "TP detected = found by the tool; TP fail-closed = refused by an error, missing coverage or mode.", ""]
    if report.get("sandbox_failed_files"):
        out += [f"**WARNING: the sandbox failed on {report['sandbox_failed_files']} file(s); the modgate:gate column "
                "is not a valid full-pipeline result** (is the job directory under allowed_roots in "
                "/etc/modgate/sandbox.conf? see --tmp-dir).", ""]
    if report.get("detector_columns"):
        out += ["Detector rows: positive = alarm (resolved opcode dangerous_import that is no code-object "
                "constructor, or CRITICAL behaviour in the observe run). There is no fail-closed refusal: an error, "
                "missing coverage or a failed load is a *no alarm* that shows up in the columns below.", ""]
    for key in ("label", "corrected_label", "set_aside"):
        t = report["tables"][key]
        if key != "label" and t["systems"] == report["tables"]["label"]["systems"]:
            continue
        if key == "set_aside":
            t = {**t, "title": f"{t['title']} ({report['executable_code_benign']} files; the others unchanged)"}
        out += [f"## file level: {t['title']}", "",
                table(t["systems"]), ""]
    models = report.get("models", {})
    if models:
        out += [f"## model level ({models['count']} models in {m['files']} files; {models['multi_file_models']} with "
                "more than one file)", "",
                "A model is malicious if any of its files is, and flagged if any of its files is flagged (the manifest "
                "`model` column groups files; without it every file is its own model).", ""]
        for key in ("model_label", "model_corrected_label"):
            t = report["tables"].get(key)
            if t and (key == "model_label" or t["systems"] != report["tables"]["model_label"]["systems"]):
                out += [f"### {t['title']}", "", table(t["systems"]), ""]
    if report.get("detector_columns"):
        out += ["## detector: findings that are not alarms (files per column)", "",
                "| column | malicious files | benign files |", "|---|---:|---:|"]
        out += [f"| {c} | {v['malicious']} | {v['benign']} |" for c, v in report["detector_columns"].items()]
        out += [""]
    out += ["## tool versions and settings", "", "```", json.dumps({k: m[k] for k in (
        "modgate_analyzers", "modgate_settings", "vanilla", "sandbox")}, indent=1), "```", ""]
    return "\n".join(out)


def write_results(report: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    js, md = out_dir / "results.json", out_dir / "results.md"
    js.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    md.write_text(render(report), encoding="utf-8")
    return js, md

