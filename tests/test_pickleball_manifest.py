"""The PickleBall manifest tool, on fake trees of harmless bytes."""
from __future__ import annotations

import csv
import hashlib
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def load():
    spec = importlib.util.spec_from_file_location("pb_manifest", ROOT / "tools" / "make_pickleball_manifest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def put(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


@pytest.fixture
def trees(tmp_path):
    mal, ben = tmp_path / "mal", tmp_path / "ben"
    put(mal / "a/m/pytorch_model.bin", b"m1")
    put(mal / "a/m/unlisted.bin", b"not listed")
    put(mal / "model-list.txt", b"a/m/pytorch_model.bin\n\n")
    for name in ("x/w.bin", "x/w.pkl", "x/y/ckpt", "x/y/w.pt", "x/w.pth", "x/training_args.bin", "x/tfevents.bin",
                 "x/readme.md", "x/w.BIN", "x/model.safetensors"):
        put(ben / name, name.encode())
    repo = tmp_path / "repo"
    put(repo / "data/dev/MANIFEST.tsv", b"sha256\tpath\n" + hashlib.sha256(b"x/w.pkl").hexdigest().encode() + b"\tp\n")
    put(repo / "data/interim/MANIFEST.tsv", b"sha256\tpath\n")
    return mal, ben, repo


def test_selects_the_files_load_all_would_and_reports_overlap(trees):
    mal, ben, repo = trees
    rows, overlap = load().build(mal, ben, repo)
    by_label = {lab: [r for r in rows if r["label"] == lab] for lab in ("malicious", "benign")}
    assert [Path(r["path"]).name for r in by_label["malicious"]] == ["pytorch_model.bin"]
    # "*pt" has no dot, so "ckpt" matches; names are case sensitive; the two excluded names are dropped
    assert sorted(Path(r["path"]).name for r in by_label["benign"]) == ["ckpt", "w.bin", "w.pkl", "w.pt", "w.pth"]
    assert all(Path(r["path"]).is_absolute() and r["source"] == f"pickleball-{r['label']}" for r in rows)
    assert rows[0]["sha256"] == hashlib.sha256(b"m1").hexdigest()
    assert [Path(o["path"]).name for o in overlap] == ["w.pkl"] and "data/dev/" in overlap[0]["also_in"]


@pytest.mark.parametrize("listed", ["a/m/missing.bin", "../ben/x/w.bin", "/etc/hostname", "a/m/pytorch_model.bin\n"
                                                                                          "a/m/pytorch_model.bin"])
def test_bad_list_entries_are_errors(trees, listed):
    mal, ben, repo = trees
    (mal / "model-list.txt").write_text(listed + "\n")
    mod = load()
    with pytest.raises(mod.ManifestError):
        mod.build(mal, ben, repo)


@pytest.mark.parametrize("where", ["benign_file", "benign_dir", "malicious_parent"])
def test_symlinks_are_errors(trees, tmp_path, where):
    mal, ben, repo = trees
    if where == "benign_file":
        (ben / "x/link.bin").symlink_to(ben / "x/w.bin")
    elif where == "benign_dir":
        (ben / "linked").symlink_to(mal)
    else:
        (mal / "b").symlink_to(mal / "a")
        (mal / "model-list.txt").write_text("b/m/pytorch_model.bin\n")
    mod = load()
    with pytest.raises(mod.ManifestError, match="symlink"):
        mod.build(mal, ben, repo)


def test_main_writes_the_manifest_bench_reads_and_fails_on_unexpected_counts(trees, tmp_path, monkeypatch, capsys):
    mal, ben, repo = trees
    mod = load()
    monkeypatch.setattr(mod, "build", lambda m, b, build=mod.build: build(m, b, repo))
    args = ["--malicious-root", str(mal), "--benign-root", str(ben), "--out", str(tmp_path / "out")]
    assert mod.main(args) == 2                                  # 1 + 5 files, not 84 + 252
    assert "malicious 1 (expected 84), benign 5 (expected 252)" in capsys.readouterr().out
    with open(tmp_path / "out/MANIFEST.tsv", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    assert len(rows) == 6 and set(rows[0]) == set(mod.COLUMNS)
    monkeypatch.setattr(mod, "EXPECTED_MALICIOUS", 1)
    monkeypatch.setattr(mod, "EXPECTED_BENIGN", 5)
    assert mod.main(args) == 0


def test_error_writes_nothing(trees, tmp_path):
    mal, ben, _ = trees
    (mal / "model-list.txt").unlink()
    mod = load()
    args = ["--malicious-root", str(mal), "--benign-root", str(ben), "--out", str(tmp_path / "out")]
    assert mod.main(args) == 1 and not (tmp_path / "out").exists()


def test_size_report_lists_the_largest_files_and_extensions(trees):
    mal, ben, repo = trees
    (ben / "x/y/w.pt").write_bytes(b"0" * 1000)
    mod = load()
    text = mod.size_report(mod.build(mal, ben, repo)[0], top=2)
    lines = text.splitlines()
    assert "largest 2:" in lines[0] and lines[1].endswith("x/y/w.pt") and "benign" in lines[1]
    assert "(none)      0 / 1" in text and ".bin        1 / 1" in text
