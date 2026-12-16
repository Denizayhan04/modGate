"""tools/fetch_devset.py with an in-memory "network"; harmless bytes only."""
import hashlib
import importlib.util
import io
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "fetch_devset", Path(__file__).parents[1] / "tools" / "fetch_devset.py")
fd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fd)

REV = "a" * 40
DATA = b"N."
SHA = hashlib.sha256(DATA).hexdigest()


def manifest(root: Path, *rows):
    dev = root / "data" / "dev"
    dev.mkdir(parents=True)
    lines = ["sha256\tlabel\tsource\tpath\tnotes"]
    lines += [f"{sha}\tbenign\t{src}\t{path}\t" for sha, src, path in rows]
    (dev / "MANIFEST.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")


def src(name="f.pkl"):
    return f"hf://datasets/org/set@{REV}/files/{name}"


def run(root, payload=DATA):
    urls, log = [], []

    def opener(url):
        urls.append(url)
        return io.BytesIO(payload)

    return fd.fetch(root, opener, log.append), urls, log


def test_downloads_verifies_and_is_idempotent(tmp_path):
    manifest(tmp_path, (SHA, src(), "data/dev/s/f.pkl"))
    rc, urls, _ = run(tmp_path)
    assert rc == 0 and urls == [f"https://huggingface.co/datasets/org/set/resolve/{REV}/files/f.pkl"]
    dest = tmp_path / "data/dev/s/f.pkl"
    assert dest.read_bytes() == DATA and dest.stat().st_mode & 0o222 == 0
    rc, urls, log = run(tmp_path)
    assert rc == 0 and urls == [] and "present=1" in log[-1]


def test_wrong_download_is_deleted_and_reported(tmp_path):
    manifest(tmp_path, (SHA, src(), "data/dev/s/f.pkl"))
    rc, _, log = run(tmp_path, payload=b"something else")
    assert rc == 1 and any(line.startswith("MISMATCH") for line in log)
    assert list((tmp_path / "data/dev/s").iterdir()) == []


def test_wrong_existing_file_is_replaced_and_reported(tmp_path):
    manifest(tmp_path, (SHA, src(), "data/dev/s/f.pkl"))
    dest = tmp_path / "data/dev/s/f.pkl"
    dest.parent.mkdir(parents=True)
    dest.write_bytes(b"corrupt")
    rc, urls, log = run(tmp_path)
    assert rc == 1 and len(urls) == 1 and dest.read_bytes() == DATA
    assert any("existing file" in line for line in log)


@pytest.mark.parametrize("path", ["data/heldout/x.pkl", "data/dev/../heldout/x", "/etc/x", "data/dev/MANIFEST.tsv"])
def test_destinations_outside_data_dev_are_refused(tmp_path, path):
    manifest(tmp_path, (SHA, src(), path))
    before = (tmp_path / "data/dev/MANIFEST.tsv").read_bytes()
    rc, urls, _ = run(tmp_path)
    assert rc == 1 and urls == []
    assert (tmp_path / "data/dev/MANIFEST.tsv").read_bytes() == before
    assert not (tmp_path / "data/heldout").exists()


@pytest.mark.parametrize("source", ["synthetic", "hf://datasets/org/set@main/f", "https://example.invalid/f"])
def test_unpinned_or_foreign_sources_are_not_fetched(tmp_path, source):
    manifest(tmp_path, (SHA, source, "data/dev/s/f.pkl"))
    rc, urls, log = run(tmp_path)
    assert rc == 0 and urls == [] and "skipped=1" in log[-1]


def test_network_error_is_reported(tmp_path):
    manifest(tmp_path, (SHA, src(), "data/dev/s/f.pkl"))

    def broken(url):
        raise OSError("offline")

    log = []
    assert fd.fetch(tmp_path, broken, log.append) == 1
    assert "failed=1" in log[-1]


def test_model_repositories_use_their_own_url(tmp_path):
    manifest(tmp_path, (SHA, f"hf://models/org/tiny@{REV}/pytorch_model.bin", "data/dev/models/m.bin"))
    rc, urls, _ = run(tmp_path)
    assert rc == 0 and urls == [f"https://huggingface.co/org/tiny/resolve/{REV}/pytorch_model.bin"]


def test_excluded_rows_are_not_fetched(tmp_path):
    manifest(tmp_path, (SHA, src(), "data/dev/s/f.pkl"))
    path = tmp_path / "data/dev/MANIFEST.tsv"
    path.write_text(path.read_text().replace("\t\n", "\texcluded: not_model_weights\n"))
    rc, urls, log = run(tmp_path)
    assert rc == 0 and urls == [] and "excluded=1" in log[-1]
