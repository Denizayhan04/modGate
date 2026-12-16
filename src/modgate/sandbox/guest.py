"""Guest program: runs ONLY inside the gVisor container, never on the host.

    python -I guest.py convert  /input/model /output
    python -I guest.py selftest /input/model /output

`selftest` runs a fixed, harmless set of probes (it never opens the model) and reports what the
container really enforces: user, capabilities, network, writable paths, memory and pid limits.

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


def _try(fn) -> str:
    try:
        fn()
        return "allowed"
    except OSError as e:
        return f"denied errno={e.errno} {e.strerror}"
    except BaseException as e:  # noqa: BLE001
        return f"error {type(e).__name__}: {e}"


def _write(path: str) -> None:
    with open(path, "xb") as f:
        f.write(b"x")
    os.unlink(path)


def _connect(addr: tuple) -> None:
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect(addr)
    finally:
        s.close()


def _first_line(path: str, key: str) -> str:
    try:
        with open(path, encoding="utf-8") as f:
            return next((ln.strip() for ln in f if ln.startswith(key)), "")
    except OSError as e:
        return f"unreadable: {e.strerror}"


def _pid_limit(limit: int = 400) -> int:
    """How many children can be created before fork fails (they sleep, then are killed)."""
    import signal
    kids = []
    try:
        for _ in range(limit):
            pid = os.fork()
            if pid == 0:
                time.sleep(20)
                os._exit(0)
            kids.append(pid)
    except OSError:
        pass
    n = len(kids)
    for pid in kids:
        try:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        except OSError:
            pass
    return n


def selftest(out_dir: str) -> dict:
    report: dict = {"schema": SCHEMA, "mode": "selftest", "status": "selftest"}
    report["uid"], report["gid"] = os.getuid(), os.getgid()
    report["cap_eff"] = _first_line("/proc/self/status", "CapEff")
    report["no_new_privs"] = _first_line("/proc/self/status", "NoNewPrivs")
    report["network"] = {"connect_1.1.1.1:53": _try(lambda: _connect(("1.1.1.1", 53))),
                         "connect_127.0.0.1:9": _try(lambda: _connect(("127.0.0.1", 9)))}
    report["write"] = {p: _try(lambda p=p: _write(p + "/probe")) for p in
                       ("/", "/etc", "/opt", "/usr", "/input", "/tmp", "/output", "/proc")}
    report["model_is_readable"] = _try(lambda: open("/input/model", "rb").read(1))
    report["model_is_writable"] = _try(lambda: open("/input/model", "ab").close())
    report["env"] = sorted(os.environ)
    report["cgroup"] = _first_line("/proc/self/cgroup", "0::")
    report["exec_true"] = _try(lambda: __import__("subprocess").run(["/usr/bin/true"], check=True, timeout=10))
    report["mkdir_tmp"] = _try(lambda: (os.mkdir("/tmp/probe-dir"), os.rmdir("/tmp/probe-dir")))
    report["pids_created_before_failure"] = _pid_limit()
    write_report(out_dir, report)               # kept even if the memory probe below kills the container
    chunks, mb = [], 0
    try:
        while mb < 2560:                        # the limit is 2048 MiB
            chunks.append(b"\x01" * (64 << 20))
            mb += 64
    except MemoryError:
        pass
    report["memory_allocated_mb"] = mb
    del chunks
    return report


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[1] not in ("convert", "selftest"):
        print("usage: guest.py convert|selftest <model> <out-dir>", file=sys.stderr)
        return 2
    report = convert(argv[2], argv[3]) if argv[1] == "convert" else selftest(argv[3])
    write_report(argv[3], report)
    return 0 if report["status"] != "guest_error" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
