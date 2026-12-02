import json
import pickle
import struct
import zipfile
from pathlib import Path

import pytest

from modgate.audit import AuditLog
from modgate.registry import Registry
from modgate.store import Store


@pytest.fixture
def gate(tmp_path):
    store = Store(tmp_path / "store").ensure()
    reg = Registry(store.db)
    yield store, reg, AuditLog(store.audit)
    reg.close()


def make_safetensors(path: Path, data: bytes = b"\x00" * 16, trailing: bytes = b"") -> Path:
    header = {"w": {"dtype": "F32", "shape": [len(data) // 4], "data_offsets": [0, len(data)]},
              "__metadata__": {"format": "pt"}}
    hb = json.dumps(header).encode()
    hb += b" " * (-len(hb) % 8)
    path.write_bytes(struct.pack("<Q", len(hb)) + hb + data + trailing)
    return path


def make_pickle(path: Path) -> Path:
    path.write_bytes(pickle.dumps({"w": [0.0, 1.0]}, protocol=4))
    return path


def make_torch_zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps({"w": 1}, protocol=2))
        zf.writestr("archive/version", "3\n")
    return path


def make_hf_dir(root: Path) -> Path:
    root.mkdir(parents=True)
    make_safetensors(root / "model.safetensors")
    (root / "config.json").write_text('{"model_type": "bert"}')
    (root / "sub").mkdir()
    (root / "sub" / "tokenizer.json").write_text('{"v": 1}')
    return root
