"""Guest program: runs ONLY inside the gVisor container, never on the host.

    python -I guest.py convert /input/model /output

`convert` loads the file with torch.load(weights_only=True) and, if that works, writes a
safetensors file plus an equivalence check. A load that fails is a normal, reportable outcome
(the model needs more than tensors); the report names the global that was refused. The only
thing the host reads back is report.json (and model.safetensors) written to /output.

Project rule 1: this is the single place torch.load is allowed to be called. Importing this
module is safe anywhere (torch is imported lazily); calling convert() is not, outside the sandbox.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time

SITE = "/opt/modgate-guest/site"
SCHEMA = 1
MAX_TEXT = 2000

_GLOBAL_PATTERNS = (
    re.compile(r"GLOBAL ([\w.]+) was not an allowed global"),
    re.compile(r"Unsupported global: GLOBAL ([\w.]+)"),
)
_MISSING_ATTR = re.compile(r"Can't get attribute '([\w.]+)' on <module '([\w.]+)'")


def blocked_global(message: str) -> str | None:
    """The module.name torch's weights-only unpickler refused, when the message says so."""
    for pattern in _GLOBAL_PATTERNS:
        m = pattern.search(message)
        if m:
            return m.group(1)
    m = _MISSING_ATTR.search(message)
    return f"{m.group(2)}.{m.group(1)}" if m else None


def failure_kind(error_type: str, message: str) -> str:
    if blocked_global(message):
        return "blocked_global"
    if "Unsupported operand" in message:
        return "unsupported_operand"
    if error_type in ("MemoryError",):
        return "out_of_memory"
    return "load_error"


def clip(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "…"


def flatten(obj, prefix: str = "") -> tuple[dict, list[str]]:
    """Tensors by dotted name, plus the paths of leaves that are not tensors."""
    import torch
    tensors: dict = {}
    other: list[str] = []
    if isinstance(obj, torch.Tensor):
        tensors[prefix or "tensor"] = obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            t, o = flatten(v, f"{prefix}.{k}" if prefix else str(k))
            tensors.update(t)
            other.extend(o)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            t, o = flatten(v, f"{prefix}.{i}" if prefix else str(i))
            tensors.update(t)
            other.extend(o)
    else:
        other.append(f"{prefix or '<root>'}:{type(obj).__name__}")
    return tensors, other


def write_report(out_dir: str, report: dict) -> None:
    tmp = os.path.join(out_dir, ".report.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, sort_keys=True)
    os.replace(tmp, os.path.join(out_dir, "report.json"))


def convert(model_path: str, out_dir: str) -> dict:
    sys.path.insert(0, SITE)
    t0 = time.monotonic()
    report: dict = {"schema": SCHEMA, "mode": "convert", "status": "load_failed"}
    try:
        import safetensors.torch as st
        import torch
        report["torch"] = torch.__version__
        report["safetensors"] = __import__("safetensors").__version__
        try:
            obj = torch.load(model_path, map_location="cpu", weights_only=True)
        except BaseException as e:  # noqa: BLE001 - every failure is data, never swallowed silently
            message = f"{e}"
            report.update(status="load_failed", error_type=type(e).__name__, error=clip(message),
                          kind=failure_kind(type(e).__name__, message), blocked_global=blocked_global(message))
            return report
        tensors, other = flatten(obj)
        if other or not tensors:
            report.update(status="not_tensors", kind="not_a_tensor_dict", non_tensor_leaves=other[:50],
                          non_tensor_count=len(other), tensor_count=len(tensors))
            return report
        tensors = {k: v.detach().contiguous().clone() for k, v in tensors.items()}
        target = os.path.join(out_dir, "model.safetensors")
        st.save_file(tensors, target, metadata={"format": "pt"})
        back = st.load_file(target)
        same = set(back) == set(tensors) and all(
            back[k].dtype == tensors[k].dtype and back[k].shape == tensors[k].shape
            and torch.equal(back[k], tensors[k]) for k in tensors)
        report.update(status="converted" if same else "equivalence_failed", tensor_count=len(tensors),
                      equivalent=same, output_bytes=os.path.getsize(target),
                      dtypes=sorted({str(v.dtype) for v in tensors.values()}))
        return report
    except BaseException as e:  # noqa: BLE001
        report.update(status="guest_error", error_type=type(e).__name__, error=clip(f"{e}"))
        return report
    finally:
        report["duration_ms"] = int((time.monotonic() - t0) * 1000)


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[1] != "convert":
        print("usage: guest.py convert <model> <out-dir>", file=sys.stderr)
        return 2
    report = convert(argv[2], argv[3])
    write_report(argv[3], report)
    return 0 if report["status"] != "guest_error" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
