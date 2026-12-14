"""tools/dev_decisions.py: label disputes and table counting (no samples needed)."""
import csv
import importlib.util
from pathlib import Path

import pytest

from modgate.decide import Decision, FileVerdict, Verdict

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location("dev_decisions", ROOT / "tools" / "dev_decisions.py")
dd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dd)


def test_dispute_changes_only_the_corrected_label():
    assert dd.corrected_label({"label": "benign", "label_dispute": "malicious: GLOBAL builtins.eval"}) == "malicious"
    assert dd.corrected_label({"label": "benign", "label_dispute": ""}) == "benign"
    assert dd.corrected_label({"label": "benign"}) == "benign"


def test_tables_follow_the_chosen_label_column():
    rows = [{"label": "benign", "corrected_label": "malicious", "outcomes": {"p": "REJ:detected"}},
            {"label": "benign", "corrected_label": "benign", "outcomes": {"p": "NEEDS_DYNAMIC"}}]
    assert [line.split()[0] for line in dd.table(rows, "p", "label").splitlines()[1:]] == ["benign"]
    corrected = dd.table(rows, "p", "corrected_label").splitlines()[1:]
    assert [line.split()[0] for line in corrected] == ["benign", "malicious"]


def test_manifest_keeps_original_labels_next_to_disputes():
    with open(ROOT / "data" / "dev" / "MANIFEST.tsv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    disputed = [r for r in rows if r["label_dispute"]]
    assert len(disputed) == 3
    assert all(r["label"] == "benign" and dd.corrected_label(r) == "malicious" for r in disputed)


@pytest.mark.parametrize("verdict,block,why,intake,column", [
    (Verdict.REJECT, True, ["critical: opcode@1 dangerous_import"], [], "REJ:detected"),
    (Verdict.REJECT, False, ["error: picklescan@1 scan_error"], [], "REJ:fail-closed"),
    (Verdict.REJECT, False, ["not analysed by opcode"], [], "REJ:fail-closed"),
    (Verdict.REJECT, False, ["pickle can carry code", "static_only mode"], [], "REJ:by-mode"),
    (Verdict.REJECT, False, ["static_only mode"], ["analyzers did not run: fickling"], "REJ:fail-closed"),
    (Verdict.NEEDS_DYNAMIC, False, [], [], "NEEDS_DYNAMIC"),
])
def test_detection_is_counted_apart_from_fail_closed(verdict, block, why, intake, column):
    d = Decision(verdict, [FileVerdict("m", verdict, why, block)], intake, "full", "1", "x")
    assert dd.outcome(d) == column
