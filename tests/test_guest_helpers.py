"""Pure helpers of the guest program. They never import torch and never load a model.

Only text that a real torch release produced belongs in these cases; the real-output cases
are added from the measurement run (tests/fixtures/guest/).
"""
import importlib.util
from pathlib import Path

PATH = Path(__file__).parents[1] / "src" / "modgate" / "sandbox" / "guest.py"
spec = importlib.util.spec_from_file_location("guest_under_test", PATH)
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)


def test_blocked_global_from_weights_only_message():
    msg = ("Weights only load failed. ... Unsupported global: GLOBAL transformers.training_args.TrainingArguments "
           "was not an allowed global by default. Please use `torch.serialization.add_safe_globals`")
    assert guest.blocked_global(msg) == "transformers.training_args.TrainingArguments"
    assert guest.failure_kind("UnpicklingError", msg) == "blocked_global"


def test_blocked_global_none_for_other_errors():
    assert guest.blocked_global("invalid load key, 'x'.") is None
    assert guest.failure_kind("UnpicklingError", "invalid load key, 'x'.") == "load_error"
    assert guest.failure_kind("RuntimeError", "Unsupported operand 149") == "unsupported_operand"
    assert guest.failure_kind("MemoryError", "") == "out_of_memory"


def test_clip_bounds_long_text():
    assert len(guest.clip("a" * 10_000)) == guest.MAX_TEXT + 1


def test_guest_refuses_unknown_modes_without_touching_anything():
    assert guest.main(["guest.py", "bogus", "/nonexistent", "/nonexistent"]) == 2
    assert guest.main(["guest.py"]) == 2


def test_report_is_written_atomically(tmp_path):
    guest.write_report(str(tmp_path), {"status": "x"})
    assert [p.name for p in tmp_path.iterdir()] == ["report.json"]


def test_observe_failure_describes_missing_modules_as_data():
    f = guest.observe_failure(ModuleNotFoundError("No module named 'sklearn'", name="sklearn"))
    assert f["status"] == "load_failed" and f["kind"] == "missing_module" and f["missing_module"] == "sklearn"
    assert guest.observe_failure(SystemExit(1))["kind"] == "exit_requested"
    assert guest.observe_failure(MemoryError())["kind"] == "out_of_memory"
    assert guest.observe_failure(ValueError("x"))["kind"] == "load_error"


def test_observe_without_a_loadable_file_is_a_failure_report_not_a_crash(tmp_path):
    # a file that is neither a zip nor a pickle: pickle.load raises, no torch is imported
    junk = tmp_path / "junk"
    junk.write_bytes(b"not a pickle at all")
    r = guest.observe(str(junk))
    assert r["status"] == "load_failed" and r["error_type"] and "duration_ms" in r


def test_weights_only_allowlist_is_pinned_and_torch_only():
    # Growing this list changes what a "tensors only" load accepts: it must be a visible, reviewed change.
    assert guest.SAFE_GLOBALS == ("torch.torch_version.TorchVersion",)
    assert all(g.startswith("torch.") for g in guest.SAFE_GLOBALS)
