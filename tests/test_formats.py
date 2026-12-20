import gzip
import io
import struct
import tarfile

import pytest
from conftest import make_pickle, make_safetensors, make_torch_zip

from modgate import formats
from modgate.formats import Format, Risk, detect


def test_safetensors_clean(tmp_path):
    d = detect(make_safetensors(tmp_path / "m.safetensors"))
    assert d.format is Format.SAFETENSORS and d.risk is Risk.LOW


def test_safetensors_trailing_bytes_flagged(tmp_path):
    d = detect(make_safetensors(tmp_path / "m.safetensors", trailing=b"EVIL"))
    assert d.format is Format.SAFETENSORS and d.risk is Risk.MEDIUM
    assert "trailing" in d.note


def test_pickle_by_magic_even_with_wrong_extension(tmp_path):
    p = make_pickle(tmp_path / "model.safetensors")  # disguised
    d = detect(p)
    assert d.format is Format.PICKLE and d.risk is Risk.HIGH
    assert "extension suggests safetensors" in d.note


def test_torch_zip(tmp_path):
    d = detect(make_torch_zip(tmp_path / "pytorch_model.bin"))
    assert d.format is Format.PYTORCH_ZIP and d.risk is Risk.HIGH


def test_gguf(tmp_path):
    p = tmp_path / "m.gguf"
    p.write_bytes(b"GGUF" + struct.pack("<I", 3) + b"\x00" * 32)
    assert detect(p).format is Format.GGUF


def test_python_source_is_high(tmp_path):
    p = tmp_path / "modeling_custom.py"
    p.write_text("import os\n")
    d = detect(p)
    assert d.format is Format.PYTHON_SOURCE and d.risk is Risk.HIGH


def test_numpy_object_dtype_is_high(tmp_path):
    hdr = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }"
    hdr += b" " * (-(10 + len(hdr) + 1) % 64) + b"\n"
    p = tmp_path / "a.npy"
    p.write_bytes(b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + b"\x80\x02N.")
    d = detect(p)
    assert d.format is Format.NUMPY and d.risk is Risk.HIGH


def test_text_and_unknown(tmp_path):
    (tmp_path / "config.json").write_text('{"a": 1}')
    assert detect(tmp_path / "config.json").format is Format.TEXT
    (tmp_path / "blob.dat").write_bytes(b"\x01\x02\x03\x04" * 8)
    assert detect(tmp_path / "blob.dat").risk is Risk.UNKNOWN


@pytest.mark.parametrize("name", ["w.joblib", "w.pkl", "w.pt", "w.bin", "w"])
def test_gzip_and_tar_are_not_assumed_to_be_pickle(tmp_path, name):
    gz = tmp_path / name
    gz.write_bytes(gzip.compress(b"N."))
    assert (detect(gz).format, detect(gz).risk) == (Format.GZIP, Risk.UNKNOWN)
    tar = tmp_path / f"t-{name}"
    with tarfile.open(tar, "w", format=tarfile.USTAR_FORMAT) as tf:
        info = tarfile.TarInfo("pickle")
        info.size = 2
        tf.addfile(info, io.BytesIO(b"N."))
    assert (detect(tar).format, detect(tar).risk) == (Format.TAR, Risk.UNKNOWN)


def test_pickle_with_protocol_header_wins_over_ustar_bytes(tmp_path):
    p = tmp_path / "w.pkl"
    p.write_bytes(b"\x80\x02" + b"A" * 255 + b"ustar" + b".")
    assert detect(p).format is Format.PICKLE


# --- protocol 0/1 pickles disguised with a text extension -----------------------------------------------
# Canary payloads only (test-samples skill): they would run `echo MODGATE_CANARY`; nothing here loads them.

CANARY_P0 = b"cos\nsystem\n(S'echo MODGATE_CANARY'\ntR."          # protocol 0, no magic number
CANARY_NO_STOP = b"cos\nsystem\n(S'echo MODGATE_CANARY'\ntR"       # payload fires on load, STOP missing
CANARY_GARBAGE = CANARY_P0[:-1] + b"\n not a pickle at all"       # payload, then junk (still ASCII)
DATA_ONLY_P0 = b"(lp0\nI1\naI2\na."                                # protocol 0 list [1, 2], no code opcode


@pytest.mark.parametrize("ext", [".json", ".txt", ".md", ".yaml", ".csv", ".jinja"])
def test_protocol0_canary_with_text_extension_is_a_pickle(tmp_path, ext):
    p = tmp_path / f"config{ext}"
    p.write_bytes(CANARY_P0)
    d = detect(p)
    assert d.format is Format.PICKLE and d.risk is Risk.HIGH and "disguised" in d.note


@pytest.mark.parametrize("payload", [CANARY_NO_STOP, CANARY_GARBAGE], ids=["no_stop", "trailing_garbage"])
def test_payload_without_clean_end_is_still_a_pickle(tmp_path, payload):
    p = tmp_path / "vocab.txt"
    p.write_bytes(payload)
    assert detect(p).format is Format.PICKLE


def test_data_only_protocol0_stream_is_conservatively_a_pickle(tmp_path):
    p = tmp_path / "list.json"
    p.write_bytes(DATA_ONLY_P0)
    assert detect(p).format is Format.PICKLE


@pytest.mark.parametrize("name,content", [
    ("config.json", b'{"model_type": "bert", "layers": [1, 2, 3]}'),
    ("README.md", b"# Title\n\nSome text. (With parentheses) and numbers 1 2 3.\n"),
    ("vocab.txt", b"hello\nworld\n[PAD]\n"),
    ("table.csv", b"1,2,3\n4,5,6\n"),
    ("tmpl.jinja", b"{% for x in y %}{{ x }}{% endfor %}"),
    ("empty.txt", b""),
    ("dots.txt", b"..."),
    ("hello.txt", b"hello world\nloop over all\n"),            # h,l,l,o spell valid opcodes, stack says no
    ("cache.yaml", b"cache: true\ncontext: 4096\n"),           # starts with GLOBAL's letter, names are not identifiers
    ("notes.md", b"class Foo\nbar baz\n"),
    ("dict.txt", b"}\n"),                                        # EMPTY_DICT then junk, no code opcode, no STOP
    ("cfg.yaml", b"a: 1\nb: [1, 2]\n"),
])
def test_ordinary_text_stays_text(tmp_path, name, content):
    p = tmp_path / name
    p.write_bytes(content)
    assert detect(p).format is Format.TEXT


def test_large_text_file_is_read_only_as_far_as_needed(tmp_path):
    p = tmp_path / "big.txt"
    p.write_bytes(b"word " * 2_000_000)                      # ~10 MB, first byte is not an opcode
    assert detect(p).format is Format.TEXT


def test_read_limit_reached_on_a_valid_stream_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(formats, "PICKLE_SNIFF_LIMIT", 1024)
    p = tmp_path / "long.txt"
    p.write_bytes(b"(" * 4096)                               # endless MARKs: valid so far, no verdict possible
    assert detect(p).format is Format.PICKLE


def test_stack_discipline_is_what_separates_text_from_a_payload(tmp_path):
    ok = tmp_path / "a.txt"
    ok.write_bytes(b"cos\nsystem\n(S'x'\ntR\nnot a pickle")        # GLOBAL, MARK, STRING, TUPLE, REDUCE ran
    assert detect(ok).format is Format.PICKLE
    no_mark = tmp_path / "b.txt"
    no_mark.write_bytes(b"S'x'\no junk")                         # OBJ without a MARK: the unpickler raises
    assert detect(no_mark).format is Format.TEXT


def test_looks_like_pickle_never_executes_anything(tmp_path):
    marker = tmp_path / "marker"
    p = tmp_path / "x.txt"
    p.write_bytes(b"cbuiltins\nopen\n(S'" + str(marker).encode() + b"'\nS'w'\ntR.")
    assert formats.looks_like_pickle(p) and not marker.exists()


@pytest.mark.parametrize("ext", [".json", ".txt", ".md", ".yaml", ".csv"])
@pytest.mark.parametrize("payload", [b"cos\nsystem\n(U\x1aecho MODGATE_CANARYtR.",             # protocol 1 opcodes
                                     b"\x80\x02cos\nsystem\nU\x1aecho MODGATE_CANARY\x85R."],   # protocol 2
                         ids=["protocol1", "protocol2"])
def test_protocol1_and_2_canaries_with_text_extension_are_pickles(tmp_path, ext, payload):
    p = tmp_path / f"notes{ext}"
    p.write_bytes(payload)
    assert detect(p).format is Format.PICKLE
