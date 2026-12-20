"""Sandbox stage with a fake backend: nothing is run in gVisor and no model is loaded."""
import os
import stat
from pathlib import Path

import pytest
from conftest import make_pickle, make_safetensors
from test_decide import scanned

from modgate import signals
from modgate.decide import Verdict, decide, load_policy
from modgate.registry import Status
from modgate.sandbox.base import FakeBackend, Result, SandboxError
from modgate.sandbox.gvisor import GVisorBackend
from modgate.sandbox.stage import SandboxStateError, converted_path, run_stage
from modgate.signals import Severity

FIX = Path(__file__).parent / "fixtures" / "gvisor"
CLEAN_TRACE = "".join(
    f"I1216 23:19:50.1  1 strace.go:5] [   1:   1] python3.12 {ph} openat(AT_FDCWD /tmp, 0x1 {p}, {fl}, 0o0)"
    + (" = 3 (0x3) (1.0µs)" if ph == "X" else "") + "\n"
    for p, fl in (("/input/model", "O_RDONLY|O_CLOEXEC"), ("/output/model.safetensors", "O_WRONLY|O_CREAT"))
    for ph in "EX")
WRAPPER = {"exit_code": 0, "timed_out": False, "timeout_s": 300,
           "runsc": {"version": "runsc version release-FAKE\nspec: 1", "dpkg": "runsc FAKE install ok installed"}}


def result(report, strace=CLEAN_TRACE, **wrapper):
    return Result({**WRAPPER, **wrapper}, report, strace, Path("."))


CONVERTED = {"status": "converted", "tensor_count": 2, "output_bytes": 9, "duration_ms": 5, "equivalent": True}
LOAD_FAILED = {"status": "load_failed", "kind": "blocked_global", "blocked_global": "a.B", "duration_ms": 5}


def run(gate, iid, backend, **kw):
    store, reg, audit = gate
    return run_stage(store, reg, audit, iid, backend, **kw)


def kinds(res, sev=None):
    return sorted({s.kind for s in res.signals if sev is None or s.severity == sev})


@pytest.fixture
def pickle_intake(gate, tmp_path):
    return scanned(gate, make_pickle(tmp_path / "m.pkl"))


def with_move(gate, iid, backend_result):
    """A backend result whose converted file exists on disk in its out_dir."""
    class B(FakeBackend):
        def run(self, job, out_dir):
            (out_dir / "model.safetensors").write_bytes(b"ST")
            r = super().run(job, out_dir)
            r.converted = out_dir / "model.safetensors"
            return r
    return B(default=backend_result)


def test_converted_run_records_the_dynamic_contract(gate, pickle_intake):
    store, reg, audit = gate
    backend = with_move(gate, pickle_intake, result(CONVERTED))
    res = run(gate, pickle_intake, backend)
    assert res.verified and not res.tampered
    assert kinds(res, Severity.CRITICAL) == [] and kinds(res, Severity.ERROR) == []
    assert {"observed", "stage_complete", "converted", "conversion_stored"} <= set(kinds(res))
    assert reg.get(pickle_intake)["status"] == Status.SCANNING.value
    stored = converted_path(store, pickle_intake, 0)
    assert stored.read_bytes() == b"ST" and stat.S_IMODE(stored.stat().st_mode) == 0o444
    (row,) = reg.query("SELECT * FROM sandbox_runs")
    assert row["status"] == "converted" and "release-FAKE" in row["runsc_version"] and row["syscalls"] == 2
    assert audit.verify() == []


def test_load_failure_is_suspicious_and_names_the_global(gate, pickle_intake):
    res = run(gate, pickle_intake, FakeBackend(default=result(LOAD_FAILED)))
    (s,) = [x for x in res.signals if x.kind == "load_failed"]
    assert s.severity == Severity.SUSPICIOUS and s.evidence["blocked_global"] == "a.B"
    assert "observed" in kinds(res)


def test_behaviour_in_a_real_trace_becomes_critical(gate, pickle_intake):
    trace = (FIX / "selftest_strace.log").read_text(encoding="utf-8")
    res = run(gate, pickle_intake, FakeBackend(default=result(CONVERTED, strace=trace)))
    assert {"network_attempt", "write_outside_sandbox"} <= set(kinds(res, Severity.CRITICAL))


def test_backend_failure_is_error_and_never_observed(gate, pickle_intake):
    res = run(gate, pickle_intake, FakeBackend(default=SandboxError("wrapper exit 3: refused")))
    assert kinds(res, Severity.ERROR) == ["sandbox_failed"] and "observed" not in kinds(res)
    assert "stage_complete" in kinds(res)


def test_unexpected_backend_exception_also_fails_closed(gate, pickle_intake):
    res = run(gate, pickle_intake, FakeBackend(default=RuntimeError("boom")))
    assert kinds(res, Severity.ERROR) == ["sandbox_failed"]


def test_timeout_and_missing_report_are_errors_without_observed(gate, pickle_intake):
    res = run(gate, pickle_intake, FakeBackend(default=result(None, timed_out=True, exit_code=None)))
    assert "timeout" in kinds(res, Severity.ERROR) and "observed" not in kinds(res)
    res = run(gate, pickle_intake, FakeBackend(default=result(None)))
    assert "no_report" in kinds(res, Severity.ERROR) and "observed" not in kinds(res)


def test_empty_trace_is_an_error(gate, pickle_intake):
    res = run(gate, pickle_intake, FakeBackend(default=result(CONVERTED, strace="")))
    assert "trace_empty" in kinds(res, Severity.ERROR)


def test_safe_formats_are_not_sent_to_the_sandbox(gate, tmp_path):
    iid = scanned(gate, make_safetensors(tmp_path / "w.safetensors"))
    backend = FakeBackend()
    res = run(gate, iid, backend)
    assert backend.jobs == [] and kinds(res) == ["stage_complete"]


def test_changed_quarantine_stops_the_stage_before_any_run(gate, pickle_intake):
    store, _, _ = gate
    target = next((store.files_dir(pickle_intake)).rglob("m.pkl"))
    os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
    target.write_bytes(b"changed")
    backend = FakeBackend(default=result(CONVERTED))
    res = run(gate, pickle_intake, backend)
    assert not res.verified and backend.jobs == [] and kinds(res, Severity.ERROR) == ["verify_failed"]


def test_jobs_carry_hash_mode_and_the_quarantined_path(gate, pickle_intake):
    store, reg, _ = gate
    backend = FakeBackend(default=result(CONVERTED))
    run(gate, pickle_intake, backend, timeout_s=77)
    (job,) = backend.jobs
    (f,) = reg.files(pickle_intake)
    assert job.sha256 == f["sha256"] and job.mode == "convert" and job.timeout_s == 77
    assert job.file == store.files_dir(pickle_intake) / f["path"]


def test_rerun_replaces_signals_but_keeps_run_history(gate, pickle_intake):
    store, reg, audit = gate
    backend = with_move(gate, pickle_intake, result(CONVERTED))
    first = run(gate, pickle_intake, backend)
    second = run(gate, pickle_intake, with_move(gate, pickle_intake, result(CONVERTED)))
    assert len(signals.load(reg, pickle_intake, stage="sandbox")) == len(first.signals) == len(second.signals)
    assert len(reg.query("SELECT * FROM sandbox_runs")) == 2
    assert audit.verify() == []


def test_unknown_intake_state_and_mode(gate, pickle_intake):
    with pytest.raises(ValueError):
        run(gate, pickle_intake, FakeBackend(), mode="bogus")
    _, reg, _ = gate
    reg.set_status(pickle_intake, Status.REJECTED, "t", "manual")
    with pytest.raises(SandboxStateError):
        run(gate, pickle_intake, FakeBackend())


# --- decide integration: the contract the policy already relies on -------------------------------

def test_converted_clean_pickle_becomes_convert_only(gate, pickle_intake):
    run(gate, pickle_intake, with_move(gate, pickle_intake, result(CONVERTED)))
    store, reg, audit = gate
    d = decide(store, reg, audit, pickle_intake, policy=load_policy())
    assert d.verdict is Verdict.CONVERT_ONLY


def test_load_failure_means_reject_in_v1(gate, pickle_intake):
    run(gate, pickle_intake, FakeBackend(default=result(LOAD_FAILED)))
    store, reg, audit = gate
    assert decide(store, reg, audit, pickle_intake, policy=load_policy()).verdict is Verdict.REJECT


def test_sandbox_critical_rejects_and_blocks_the_hash(gate, pickle_intake):
    trace = (FIX / "selftest_strace.log").read_text(encoding="utf-8")
    run(gate, pickle_intake, FakeBackend(default=result(CONVERTED, strace=trace)))
    store, reg, audit = gate
    d = decide(store, reg, audit, pickle_intake, policy=load_policy())
    assert d.verdict is Verdict.REJECT
    assert reg.query("SELECT * FROM blocked_files WHERE intake_id = ?", (pickle_intake,))


# --- the real backend's translation of the wrapper (a fake sudo and a fake wrapper script) -------

def script(path, body):
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return str(path)


def fake(tmp_path, wrapper_body):
    sudo = script(tmp_path / "sudo", 'shift\nexec "$@"\n')          # drops -n like sudo would
    return GVisorBackend(wrapper=script(tmp_path / "wrapper", wrapper_body), sudo=sudo)


JOB_ARGS = ("convert", "--file", "x", "--sha256", "a" * 64, "--out-dir")


def job(tmp_path):
    from modgate.sandbox.base import Job
    return Job(tmp_path / "m.bin", "a" * 64, "convert", 5)


def test_gvisor_backend_reads_wrapper_outputs(tmp_path):
    body = ('out=""; while [ $# -gt 0 ]; do [ "$1" = --out-dir ] && out="$2"; shift; done\n'
            'echo \'{"exit_code": 0, "timed_out": false, "runsc": {"version": "v"}}\' > "$out/result.json"\n'
            'echo \'{"status": "converted"}\' > "$out/report.json"; echo ST > "$out/model.safetensors"\n'
            'echo log > "$out/strace.log"\n')
    out = tmp_path / "out"
    out.mkdir()
    r = fake(tmp_path, body).run(job(tmp_path), out)
    assert r.report == {"status": "converted"} and r.strace == "log\n" and r.converted == out / "model.safetensors"
    assert r.runsc == {"version": "v"}


@pytest.mark.parametrize("code", [2, 3, 4])
def test_gvisor_backend_turns_wrapper_failures_into_sandbox_errors(tmp_path, code):
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(SandboxError, match=f"exit {code}"):
        fake(tmp_path, f"echo refused >&2; exit {code}\n").run(job(tmp_path), out)


def test_gvisor_backend_without_result_file_is_an_error(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(SandboxError, match="unreadable"):
        fake(tmp_path, "exit 0\n").run(job(tmp_path), out)


def test_gvisor_backend_garbled_report_counts_as_no_report(tmp_path):
    body = ('out=""; while [ $# -gt 0 ]; do [ "$1" = --out-dir ] && out="$2"; shift; done\n'
            'echo \'{"exit_code": 0}\' > "$out/result.json"; echo "not json" > "$out/report.json"\n')
    out = tmp_path / "out"
    out.mkdir()
    assert fake(tmp_path, body).run(job(tmp_path), out).report is None


# --- observe mode: same contract, own stage, never mixed up with the convert run -----------------------

LOADED = {"status": "loaded", "loader": "pickle.load", "result_type": "builtins.dict", "duration_ms": 3}


def test_observe_records_under_its_own_stage_with_the_same_contract(gate, pickle_intake):
    store, reg, audit = gate
    res = run(gate, pickle_intake, FakeBackend(default=result(LOADED)), mode="observe")
    assert {"observed", "stage_complete", "loaded"} <= set(kinds(res))
    assert signals.load(reg, pickle_intake, stage="sandbox") == []
    assert len(signals.load(reg, pickle_intake, stage="observe")) == len(res.signals)
    (row,) = reg.query("SELECT * FROM sandbox_runs")
    assert row["mode"] == "observe" and row["status"] == "loaded" and "release-FAKE" in row["runsc_version"]
    assert audit.verify() == []


def test_observe_behaviour_uses_the_same_rules(gate, pickle_intake):
    trace = (FIX / "exec_clone_strace.log").read_text(encoding="utf-8")
    res = run(gate, pickle_intake, FakeBackend(default=result(LOADED, strace=trace)), mode="observe")
    assert "exec" in kinds(res, Severity.CRITICAL)


def test_observe_load_failure_and_missing_module_are_suspicious(gate, pickle_intake):
    failed = {"status": "load_failed", "kind": "missing_module", "missing_module": "sklearn", "error_type": "E"}
    res = run(gate, pickle_intake, FakeBackend(default=result(failed)), mode="observe")
    (s,) = [x for x in res.signals if x.kind == "load_failed"]
    assert s.severity == Severity.SUSPICIOUS and s.evidence["missing_module"] == "sklearn"


def test_both_modes_coexist_and_rerunning_one_keeps_the_other(gate, pickle_intake):
    store, reg, _ = gate
    run(gate, pickle_intake, with_move(gate, pickle_intake, result(CONVERTED)))
    run(gate, pickle_intake, FakeBackend(default=result(LOADED)), mode="observe")
    run(gate, pickle_intake, FakeBackend(default=result(LOADED)), mode="observe")
    assert converted_path(store, pickle_intake, 0).read_bytes() == b"ST"
    assert signals.load(reg, pickle_intake, stage="sandbox") and signals.load(reg, pickle_intake, stage="observe")
    assert [r["mode"] for r in reg.query("SELECT mode FROM sandbox_runs ORDER BY id")] == [
        "convert", "observe", "observe"]


def test_observe_results_do_not_change_the_decision_unless_enabled(gate, pickle_intake):
    store, reg, audit = gate
    run(gate, pickle_intake, with_move(gate, pickle_intake, result(CONVERTED)))
    run(gate, pickle_intake, FakeBackend(default=result(LOADED, strace=(FIX / "exec_clone_strace.log").read_text())),
        mode="observe")
    assert decide(store, reg, audit, pickle_intake, policy=load_policy()).verdict is Verdict.CONVERT_ONLY


# --- memory limit plumbing and the strace log limit ----------------------------------------------------------

def test_job_memory_is_validated_and_only_sent_when_not_default(gate, pickle_intake, tmp_path):
    from modgate.sandbox.base import Job
    with pytest.raises(ValueError):
        Job(tmp_path / "x", "0" * 64, "observe", 10, memory_mb=12289)
    with pytest.raises(ValueError):
        Job(tmp_path / "x", "0" * 64, "observe", 10, memory_mb=10)
    backend = FakeBackend(default=result(CONVERTED))
    run(gate, pickle_intake, backend, memory_mb=8192)
    assert backend.jobs[0].memory_mb == 8192
    backend = FakeBackend(default=result(CONVERTED))
    run(gate, pickle_intake, backend)
    assert backend.jobs[0].memory_mb == 2048


def test_gvisor_backend_passes_memory_only_when_changed(tmp_path):
    from modgate.sandbox.base import Job
    seen = tmp_path / "argv"
    body = f'printf "%s\\n" "$@" > {seen}\nexit 3\n'
    backend = fake(tmp_path, body)
    f = tmp_path / "m.bin"
    f.write_bytes(b"x")
    for mb, expected in ((2048, False), (6144, True)):
        with pytest.raises(SandboxError):
            backend.run(Job(f, "0" * 64, "observe", 10, mb), tmp_path)
        assert ("--memory-mb" in seen.read_text().split()) is expected


def test_strace_log_over_the_cap_is_an_error_not_a_clean_run(gate, pickle_intake):
    refused = {"outputs": {"strace.log": {"refused": "log larger than the cap", "source_bytes": 300 << 20}}}
    res = run(gate, pickle_intake, FakeBackend(default=result(CONVERTED, **refused)), mode="observe")
    assert "trace_limit" in kinds(res, Severity.ERROR)
    sig = next(s for s in res.signals if s.kind == "trace_limit")
    assert sig.evidence["source_bytes"] == 300 << 20
    ok = run(gate, pickle_intake, FakeBackend(default=result(CONVERTED)), mode="observe")
    assert "trace_limit" not in kinds(ok)


def test_only_formats_limits_which_files_are_run(gate, tmp_path):
    iid = scanned(gate, make_pickle(tmp_path / "m.pkl"))
    backend = FakeBackend(default=result(CONVERTED))
    res = run(gate, iid, backend, mode="observe", only_formats={"pytorch_zip"})
    assert backend.jobs == [] and "stage_complete" in kinds(res)
