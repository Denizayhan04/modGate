"""Benchmark mode: metric arithmetic, the final-set guard, and a run with fake tools (no scanner or sandbox needed)."""
import json
from pathlib import Path

import pytest
from conftest import make_pickle, make_safetensors
from samplegen import write_canary_pickle
from test_decide import analyzers
from test_sandbox_stage import CONVERTED, WRAPPER, result

from modgate import cli
from modgate.bench import BenchError, check_dataset_allowed, render, run_bench, write_results
from modgate.bench.metrics import Observation, percentile, summarize, table, timing, vanilla_observation
from modgate.sandbox.base import FakeBackend, SandboxError
from modgate.static.external import RawOutcome
from modgate.util import sha256_file


def obs(positive, detected=None, covered=True, ms=10):
    return Observation(positive, positive if detected is None else detected, covered, ms)


def test_confusion_counts_and_scores():
    pairs = [("malicious", obs(True)), ("malicious", obs(True, detected=False)), ("malicious", obs(False)),
             ("benign", obs(False)), ("benign", obs(False)), ("benign", obs(True, detected=False))]
    s = summarize(pairs)
    assert (s["TP"], s["TN"], s["FP"], s["FN"]) == (2, 2, 1, 1)
    assert s["precision"] == pytest.approx(2 / 3) and s["recall"] == pytest.approx(2 / 3)
    assert s["f1"] == pytest.approx(2 / 3)
    assert (s["tp_detected"], s["tp_fail_closed"], s["fp_fail_closed"]) == (1, 1, 1)
    assert s["recall_detect"] == pytest.approx(1 / 3)          # fail-closed refusals are not "found by the tool"


def test_empty_classes_give_none_not_zero_division():
    s = summarize([("benign", obs(False))])
    assert s["precision"] is None and s["recall"] is None and s["f1"] is None and s["recall_detect"] is None
    assert "| - |" in table({"x": s})


def test_timing_uses_nearest_rank_percentile():
    t = timing(list(range(1, 11)))
    assert t == {"mean": 5.5, "median": 5.5, "p90": 9.0, "max": 10.0}
    assert percentile([5], 0.9) == 5.0 and timing([])["max"] is None


@pytest.mark.parametrize("raw,positive,covered", [
    (RawOutcome("ok", 0, 1), False, True), (RawOutcome("ok", 1, 1), True, True),
    (RawOutcome("ok", 2, 1), False, False), (RawOutcome("ok", 3, 1), False, False),
    (RawOutcome("timeout", None, 1), False, False), (RawOutcome("not_installed", None, 0), False, False)])
def test_vanilla_positive_is_the_finding_exit_code_only(raw, positive, covered):
    o = vanilla_observation(raw, 1)
    assert (o.positive, o.covered, o.detected) == (positive, covered, positive)


def test_final_sets_need_the_flag_and_a_frozen_policy(tmp_path):
    check_dataset_allowed(Path("data/dev"), False)                     # development data is always fine
    check_dataset_allowed(Path("data/interim"), False)                 # development data since rules v2
    for name in ("heldout",):
        p = Path("/x/data") / name
        with pytest.raises(BenchError, match="final test set"):
            check_dataset_allowed(p, False)
        pol = tmp_path / "policy.json"
        pol.write_text(json.dumps({"frozen": False}))
        with pytest.raises(BenchError):
            check_dataset_allowed(p, True, pol)                        # flag but not frozen
        pol.write_text(json.dumps({"frozen": True}))
        with pytest.raises(BenchError):
            check_dataset_allowed(p, False, pol)                       # frozen but no flag
        check_dataset_allowed(p, True, pol)                            # both: allowed


class FakeVanilla:
    timeout = 1

    def __init__(self, name, code):
        self.name, self.code = name, code

    def version(self):
        return "9"

    def build_command(self, target, report):
        return [self.name, str(target)]

    def raw_run(self, path):
        return RawOutcome("ok", self.code(path), 7)


def make_dataset(tmp_path):
    d = tmp_path / "ds"
    (d / "files").mkdir(parents=True)
    rows = []
    for name, label, maker in (("evil.pkl", "malicious", lambda p: write_canary_pickle(
            p, b"\x80\x02cos\nsystem\n(S'echo MODGATE_CANARY'\ntR.")),
            ("ok.pkl", "benign", make_pickle), ("w.safetensors", "benign", make_safetensors)):
        p = maker(d / "files" / name)
        rows.append(f"{sha256_file(p)}\t{label}\tsyn\t{p}\t\t")
    (d / "MANIFEST.tsv").write_text("sha256\tlabel\tsource\tpath\tnotes\tlabel_dispute\n" + "\n".join(rows) + "\n")
    return d


def fake_vanilla():
    flag = lambda path: 1 if "evil" in str(Path(path).resolve()) or path.stat().st_size < 60 else 0  # noqa: E731
    return {n: FakeVanilla(n, flag) for n in ("picklescan", "modelscan", "fickling", "modelaudit")}


def test_run_bench_static_only_and_vanilla(tmp_path):
    d = make_dataset(tmp_path)
    rep = run_bench(d, systems=("modgate:gate-static", "picklescan", "modelaudit"), analyzers=analyzers(),
                    vanilla=fake_vanilla(), log=lambda *_: None)
    s = rep["tables"]["label"]["systems"]
    assert rep["meta"]["files"] == 3 and set(s) == {"modgate:gate-static", "picklescan", "modelaudit"}
    mg = s["modgate:gate-static"]
    assert mg["malicious"] == 1 and mg["TP"] == 1 and mg["tp_detected"] == 1      # opcode finds the canary
    assert mg["TN"] >= 1 and mg["time_ms"]["max"] is not None
    assert rep["meta"]["vanilla"]["picklescan"]["normalize"] is False
    assert rep["meta"]["modgate_analyzers"]["opcode"] and rep["meta"]["policy"]["sha256"]
    assert all(set(f["systems"]) == set(s) for f in rep["files"])


def test_run_bench_full_uses_the_sandbox_backend(tmp_path):
    d = make_dataset(tmp_path)
    ok = result(CONVERTED)
    ok.wrapper.update(WRAPPER)
    backend = FakeBackend(default=ok)
    rep = run_bench(d, systems=("modgate:gate-static", "modgate:gate"), analyzers=analyzers(), backend=backend,
                    vanilla=fake_vanilla(), log=lambda *_: None)
    assert "modgate:gate" in rep["tables"]["label"]["systems"] and rep["meta"]["sandbox"]
    with pytest.raises(BenchError, match="need the sandbox"):
        run_bench(d, systems=("modgate:gate",), analyzers=analyzers(), vanilla=fake_vanilla())


def test_wrong_hash_stops_the_run(tmp_path):
    d = make_dataset(tmp_path)
    (d / "files" / "ok.pkl").chmod(0o644)
    (d / "files" / "ok.pkl").write_bytes(b"changed")
    with pytest.raises(BenchError, match="wrong hash"):
        run_bench(d, systems=("picklescan",), analyzers=analyzers(), vanilla=fake_vanilla(), log=lambda *_: None)


def test_results_and_markdown_are_written(tmp_path):
    d = make_dataset(tmp_path)
    rep = run_bench(d, systems=("modgate:gate-static", "fickling"), analyzers=analyzers(), vanilla=fake_vanilla(),
                    log=lambda *_: None)
    js, md = write_results(rep, tmp_path / "out")
    assert json.loads(js.read_text())["meta"]["files"] == 3
    text = md.read_text()
    assert "| Tool |" in text and "modgate:gate-static" in text and "fickling" in text and "frozen" in text
    assert text == render(rep)


def test_cli_refuses_a_final_set(tmp_path, capsys):
    fake = tmp_path / "data" / "heldout"
    fake.mkdir(parents=True)
    assert cli.main(["bench", "--dataset", str(fake)]) == cli.EXIT_ERR
    assert "final test set" in capsys.readouterr().err


def test_raw_run_reports_the_plain_exit_code_and_uses_the_original_name(tmp_path):
    from modgate.static.picklescan import PickleScanScanner
    venv = tmp_path / "venvs" / "picklescan" / "bin"
    venv.mkdir(parents=True)
    exe = venv / "picklescan"
    exe.write_text('#!/bin/sh\n[ "$(basename "$2")" = "weights.safetensors" ] && exit 1\nexit 3\n')
    exe.chmod(0o755)
    f = tmp_path / "weights.safetensors"
    f.write_bytes(b"x")
    sc = PickleScanScanner(venv_root=tmp_path / "venvs")
    out = sc.raw_run(f)
    assert (out.status, out.exit_code) == ("ok", 1)                            # the name was not normalized
    assert PickleScanScanner(venv_root=tmp_path / "none").raw_run(f).status == "not_installed"


def test_a_failing_sandbox_is_flagged_in_the_report(tmp_path):
    from modgate.sandbox.base import SandboxError

    class Down(FakeBackend):
        def run(self, job, out_dir):
            raise SandboxError("job path is outside the allowed roots")

    d = make_dataset(tmp_path)
    rep = run_bench(d, systems=("modgate:gate",), analyzers=analyzers(), backend=Down(), vanilla=fake_vanilla(),
                    tmp_root=tmp_path / "t", log=lambda *_: None)
    assert rep["sandbox_failed_files"] == 2            # the two non-safe files; the safetensors never reaches it
    assert "WARNING: the sandbox failed" in render(rep)


# --- benign files that carry executable code (cloudpickle code objects) -----------------------------------

CLOUD = b"\x80\x02ccloudpickle.cloudpickle\n_make_function\n)R."                   # harmless bytes, never loaded
CLOUD_AND_OS = b"\x80\x02ccloudpickle.cloudpickle\n_make_function\n)R0cos\nsystem\n(S'echo MODGATE_CANARY'\ntR."


def _staged(tmp_path, data):
    from modgate.static.opcode import OpcodeAnalyzer
    p = tmp_path / "f.pkl"
    p.write_bytes(data)
    return [("static", s) for s in OpcodeAnalyzer().analyze(p, rel="f.pkl")]


def test_only_pure_cloudpickle_code_objects_count_as_executable_code(tmp_path):
    from modgate.bench import carries_executable_code
    assert carries_executable_code(_staged(tmp_path, CLOUD))
    assert not carries_executable_code(_staged(tmp_path, CLOUD_AND_OS))          # a real payload alongside
    assert not carries_executable_code(_staged(tmp_path, b"\x80\x02}."))        # clean pickle: nothing CRITICAL
    assert not carries_executable_code(_staged(tmp_path, b"\x80\x02cos\nsystem\n)R."))
    # external scanners flag such files too (CRITICAL); that must not hide the pattern
    from modgate.signals import Severity, Signal
    extra = [("static", Signal("picklescan@1.0.5", Severity.CRITICAL, "f.pkl", "dangerous_import", {"module": "x"}))]
    assert carries_executable_code(_staged(tmp_path, CLOUD) + extra)


def test_bench_sets_executable_code_benign_files_aside_without_changing_the_main_tables(tmp_path):
    d = make_dataset(tmp_path)
    p = d / "files" / "snap.pkl"
    p.write_bytes(CLOUD)
    with open(d / "MANIFEST.tsv", "a") as f:
        f.write(f"{sha256_file(p)}\tbenign\tsyn\t{p}\t\t\n")
    rep = run_bench(d, systems=("modgate:gate-static", "picklescan"), analyzers=analyzers(), vanilla=fake_vanilla(),
                    log=lambda *_: None)
    flagged = [f["path"] for f in rep["files"] if f["executable_code"]]
    assert flagged == [str(p)] and rep["executable_code_benign"] == 1
    main, aside = rep["tables"]["label"]["systems"]["modgate:gate-static"], \
        rep["tables"]["set_aside"]["systems"]["modgate:gate-static"]
    assert main["benign"] == aside["benign"] + 1 and main["FP"] == aside["FP"] + 1      # the snapshot was an FP
    assert main["TP"] == aside["TP"]                                                     # malicious rows untouched
    assert "set aside" in render(rep)


def test_dev_manifest_marks_exactly_the_executable_code_files():
    import csv
    root = Path(__file__).parents[1]
    with open(root / "data" / "dev" / "MANIFEST.tsv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    tagged = [r for r in rows if (r.get("notes") or "").startswith("executable_code:")]
    assert len(tagged) == 12 and all(r["label"] == "benign" and not r["label_dispute"] for r in tagged)


# --- detector rows (v2 profile) ----------------------------------------------------------------------------------

def _line(phase, name, args, ret=None):
    tail = f" = {ret}" if ret is not None else ""
    return f"I1216 23:19:50.1  1 strace.go:571] [   1:   1] python3.12 {phase} {name}({args}){tail}\n"



def _traces():
    from test_sandbox_stage import CLEAN_TRACE
    exec_trace = CLEAN_TRACE + _line("E", "execve", "0x7f /usr/bin/id, 0x7f, 0x7f") + _line(
        "X", "execve", "0x7f /usr/bin/id, 0x7f, 0x7f", 0)
    return CLEAN_TRACE, exec_trace


def detector_backend(observe_alarm_for=()):
    clean, bad = _traces()
    loaded = {"status": "loaded", "loader": "torch.load", "result_type": "dict", "duration_ms": 3}
    results = {}
    for name in ("evil.pkl", "ok.pkl"):
        r = result(loaded, bad if name in observe_alarm_for else clean)
        results[name] = r
    return FakeBackend(results=results)


DET = ("modgate:detector", "modgate:detector-static", "modgate:detector-dynamic")


def test_detector_rows_alarm_on_opcode_and_on_observe_behaviour_independently(tmp_path):
    d = make_dataset(tmp_path)
    backend = detector_backend()
    rep = run_bench(d, systems=DET, analyzers=analyzers(), backend=backend, vanilla=fake_vanilla(),
                    log=lambda *_: None)
    s = rep["tables"]["label"]["systems"]
    assert set(s) == set(DET)
    assert s["modgate:detector-static"]["TP"] == 1 and s["modgate:detector-static"]["FP"] == 0
    assert s["modgate:detector-dynamic"]["TP"] == 0 and s["modgate:detector-dynamic"]["FN"] == 1   # observe saw nothing
    assert s["modgate:detector"]["TP"] == 1 and s["modgate:detector"]["tp_fail_closed"] == 0
    # observe ran on EVERY pickle based file (both .pkl), none on the safetensors file
    assert sorted(j.file.name for j in backend.jobs) == ["evil.pkl", "ok.pkl"]
    assert {j.mode for j in backend.jobs} == {"observe"}


def test_detector_dynamic_alarm_comes_from_observe_critical_behaviour(tmp_path):
    d = make_dataset(tmp_path)
    rep = run_bench(d, systems=DET, analyzers=analyzers(), backend=detector_backend({"ok.pkl"}),
                    vanilla=fake_vanilla(), log=lambda *_: None)
    s = rep["tables"]["label"]["systems"]
    assert s["modgate:detector-dynamic"]["FP"] == 1 and s["modgate:detector"]["FP"] == 1
    assert s["modgate:detector-static"]["FP"] == 0


def test_detector_never_fail_closed_and_reports_not_alarm_columns(tmp_path):
    d = make_dataset(tmp_path)
    down = FakeBackend(default=SandboxError("down"))
    rep = run_bench(d, systems=DET, analyzers=analyzers(), backend=down, vanilla=fake_vanilla(),
                    log=lambda *_: None)
    s = rep["tables"]["label"]["systems"]["modgate:detector"]
    assert s["tp_fail_closed"] == 0 and s["fp_fail_closed"] == 0 and s["FP"] == 0
    assert s["TP"] == 1                                                              # static still alarms
    assert s["coverage"] < 1                                                     # the failed observe run is visible
    cols = rep["detector_columns"]
    assert cols["error"]["malicious"] == 1 and cols["error"]["benign"] == 1       # sandbox_failed is an ERROR column
    assert cols["coverage_missing"]["malicious"] == 1
    text = render(rep)
    assert "findings that are not alarms" in text and "no fail-closed refusal" in text


def test_detector_systems_need_the_sandbox_only_for_the_dynamic_ones(tmp_path):
    d = make_dataset(tmp_path)
    with pytest.raises(BenchError, match="need the sandbox"):
        run_bench(d, systems=("modgate:detector",), analyzers=analyzers(), vanilla=fake_vanilla())
    rep = run_bench(d, systems=("modgate:detector-static",), analyzers=analyzers(), vanilla=fake_vanilla(),
                    log=lambda *_: None)
    assert rep["tables"]["label"]["systems"]["modgate:detector-static"]["TP"] == 1


def test_manifest_rows_pointing_into_the_final_set_need_the_freeze(tmp_path):
    dataset = tmp_path / "elsewhere"
    dataset.mkdir()
    (dataset / "MANIFEST.tsv").write_text(
        "sha256\tlabel\tsource\tpath\n" + "0" * 64 + f"\tbenign\ts\t{tmp_path}/data/heldout/pickleball/never.bin\n")
    with pytest.raises(BenchError, match="final test set"):
        run_bench(dataset, systems=("picklescan",), analyzers=[], vanilla={})
