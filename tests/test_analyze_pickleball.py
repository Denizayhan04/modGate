"""The PickleBall analysis tool, on a synthetic result file (no model file, nothing from data/heldout)."""
from __future__ import annotations

import importlib.util
import json
from math import comb
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def load():
    spec = importlib.util.spec_from_file_location("pb_analysis", ROOT / "tools" / "analyze_pickleball.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


A = load()
SYSTEMS = (A.DETECTOR, A.DETECTOR_NS, A.DETECTOR_STATIC, A.DETECTOR_DYNAMIC, A.GATE, A.GATE_STATIC, *A.VANILLA)


def obs(positive: bool, covered: bool = True, outcome: str = "x", reasons: list[str] | None = None) -> dict:
    d = {"positive": positive, "detected": positive, "covered": covered, "ms": 1, "outcome": outcome}
    if reasons:
        d["reasons"] = reasons
    return d


def entry(path: str, label: str, det: bool, ps: bool, *, static_ok: bool = True, observe_ok: bool = True,
          columns: dict | None = None, gate_reasons: list[str] | None = None) -> dict:
    systems = {s: obs(False) for s in SYSTEMS}
    systems[A.DETECTOR] = obs(det, static_ok and observe_ok)
    systems[A.DETECTOR_STATIC] = obs(det, static_ok)
    systems[A.DETECTOR_DYNAMIC] = obs(det, observe_ok)
    systems["picklescan"] = obs(ps)
    systems[A.GATE_STATIC] = obs(True, outcome="REJ:by-mode",
                                 reasons=gate_reasons or ["critical: opcode@2 dangerous_import"])
    systems[A.GATE] = obs(True, outcome="REJ:fail-closed", reasons=["dynamic: sandbox@1 load_failed"])
    cols = {c: False for c in ("unlisted_core_import", "resource_limit", "external_critical", "error",
                               "coverage_missing", "load_failed", "code_object")}
    cols.update(columns or {})
    return {"path": path, "label": label, "corrected_label": label, "format": "pickle", "systems": systems,
            "executable_code": False, "detector_columns": cols, "model": path}


@pytest.fixture
def files():
    out = [entry(f"/x/pickleball/malicious/m{i}.pkl", "malicious", True, i < 2) for i in range(6)]
    out.append(entry("/x/pickleball/malicious/miss.pt", "malicious", False, False,
                     columns={"load_failed": True, "external_critical": True},
                     gate_reasons=["suspicious: opcode@2 unknown_import"]))
    out += [entry(f"/x/pickleball/benign/b{i}.bin", "benign", False, i < 3) for i in range(10)]
    out.append(entry("/x/pickleball/benign/big.bin", "benign", False, False, static_ok=False,
                     columns={"error": True, "coverage_missing": True}))
    return out


def test_confusion_and_f1(files):
    assert A.confusion(files, A.DETECTOR) == (6, 11, 0, 1)
    assert A.confusion(files, "picklescan") == (2, 8, 3, 5)
    assert A.f1_of(6, 0, 1) == pytest.approx(12 / 13)
    assert A.f1_of(0, 5, 5) == 0.0


@pytest.mark.parametrize("b,c,p", [(0, 0, 1.0), (5, 5, 1.0), (10, 0, 2 / 1024), (3, 0, 0.25), (20, 1, None)])
def test_mcnemar_exact(b, c, p):
    n = b + c
    expected = p if p is not None else min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)
    assert A.mcnemar_exact(b, c) == pytest.approx(expected)
    assert A.mcnemar_exact(b, c) == A.mcnemar_exact(c, b)


def test_discordant_counts_right_and_wrong(files):
    only_det, only_ps = A.discordant(files, A.DETECTOR, "picklescan")
    # picklescan misses 4 detected malicious files and flags 3 benign ones; the detector is right on all of them
    assert (only_det, only_ps) == (7, 0)


def test_bootstrap_is_reproducible_and_brackets_the_point_estimate(files):
    pair = (A.DETECTOR, "picklescan")
    one = A.bootstrap(files, pair, 400, 7)
    two = A.bootstrap(files, pair, 400, 7)
    assert one == two
    for s in pair:
        lo, hi = one[s]
        assert 0.0 <= lo <= A.f1_system(files, s) <= hi <= 1.0
    assert one["diff"][0] <= A.f1_system(files, pair[0]) - A.f1_system(files, pair[1]) <= one["diff"][1]
    assert A.bootstrap(files, pair, 400, 8) != one


def test_scope_splits_no_alarm_by_opcode_completion(files):
    text = A.section_scope(files)
    assert "| TN (benign, alarm yok) | 10 | 1 | 11 |" in text
    assert "| FN (zararlı, alarm yok) | 1 | 0 | 1 |" in text
    assert "yalnızca opcode ile **10 / 11**" in text
    assert "1 `error`" in text and "1 `coverage_missing`" in text      # the file opcode did not finish


def test_fn_section_explains_from_the_columns(files):
    text = A.section_fn(files)
    assert "miss.pt" in text and "unknown_import" in text and "`load_failed`" in text
    assert "m0.pkl" not in text                                         # only misses are listed


def test_overlap_and_dedup_filters(files):
    manifest = [{"path": f["path"], "sha256": "dup" if "m1.pkl" in f["path"] or "m0.pkl" in f["path"] else f["path"]}
                for f in files]
    deduped = A.deduplicate(files, manifest)
    assert len(deduped) == len(files) - 1
    with pytest.raises(ValueError):
        A.deduplicate(files, manifest[:-1])
    text = A.section_overlap(files, {files[0]["path"]})
    assert "Kalan: 17 dosya" in text and "çakışan 1 dosya" in text


def test_compare_recomputes_published_f1_and_flags_differences(files):
    text = A.section_compare(files)
    assert "| PickleScan | 79 | 16 | 88,27 |" in text
    assert "| Fickling | 2 | 252 | 1,18 |" in text
    assert "ön baskı" in text


def test_build_end_to_end_is_deterministic(files, tmp_path):
    report = {"meta": {"git": {"commit": "a" * 40}, "policy": {"version": "2", "frozen": True},
                       "manifest_sha256": "b" * 64}, "files": files}
    res = tmp_path / "results.json"
    res.write_text(json.dumps(report), encoding="utf-8")
    out_a, out_b = tmp_path / "a.md", tmp_path / "b.md"
    assert A.main([str(res), "--samples", "200", "--out", str(out_a)]) == 0
    assert A.main([str(res), "--samples", "200", "--out", str(out_b)]) == 0
    assert out_a.read_text(encoding="utf-8") == out_b.read_text(encoding="utf-8")
    assert "## 5. Yayınlarla kıyas" in out_a.read_text(encoding="utf-8")


def test_table4_subset_drops_exactly_the_listed_benign_files_and_fails_closed(files, tmp_path):
    manifest = [{"path": f["path"], "label": f["label"], "sha256": f["path"]} for f in files]
    drop = ["benign/b0.bin", "benign/b5.bin"]
    kept, removed = A.table4_split(files, manifest, drop, expected=2)
    assert len(kept) == len(files) - 2 and {A.short(f["path"]) for f in removed} == set(drop)
    text = A.section_table4(kept, removed)
    assert "koşudan sonra" in text
    (row,) = [ln for ln in text.splitlines() if ln.startswith("| picklescan |")]
    assert row.split("|")[2:6] == [" 2 ", " 7 ", " 2 ", " 5 "] and row.rstrip(" |").endswith("| 1")
    for bad in (["benign/b0.bin"], ["benign/b0.bin", "benign/b0.bin"], ["benign/b0.bin", "benign/none.bin"],
                ["benign/b0.bin", "malicious/m0.pkl"]):
        with pytest.raises(ValueError):
            A.table4_split(files, manifest, bad, expected=2)
    listing = tmp_path / "x.txt"
    listing.write_text("# comment\n\nbenign/b0.bin\n", encoding="utf-8")
    assert A.read_exclude(listing) == ["benign/b0.bin"]


def test_committed_exclude_list_holds_sixteen_benign_paths():
    paths = A.read_exclude(ROOT / "data" / "pickleball" / "table4_exclude.txt")
    assert len(set(paths)) == 16 and all(p.startswith("benign/") for p in paths)
