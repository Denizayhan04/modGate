import struct

from conftest import make_pickle, make_safetensors, make_torch_zip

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
