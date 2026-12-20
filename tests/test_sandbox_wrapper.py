"""The root-owned sandbox wrapper, exercised as an ordinary user with a fake runsc.

Nothing here runs gVisor or loads a model: the "model" is opaque bytes and the fake runsc
is a shell script that writes the files a real guest would.
"""
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import stat
from pathlib import Path

import pytest

PATH = Path(__file__).parents[1] / "tools" / "sandbox" / "modgate-sandbox-run"
loader = importlib.machinery.SourceFileLoader("sandbox_run", str(PATH))
spec = importlib.util.spec_from_loader("sandbox_run", loader)
sr = importlib.util.module_from_spec(spec)
loader.exec_module(sr)

DATA = b"opaque model bytes"
SHA = hashlib.sha256(DATA).hexdigest()

FAKE_RUNSC = """#!/bin/bash
# fake runsc: --version, kill, delete, run
case "$*" in
  *--version*) echo "runsc version fake-1"; exit 0;;
  *" kill "*|*" delete "*) exit 0;;
esac
for a in "$@"; do case "$a" in --debug-log=*) log="${a#--debug-log=}";; --bundle) :;; esac; done
bundle=""; prev=""
for a in "$@"; do [ "$prev" = "--bundle" ] && bundle="$a"; prev="$a"; done
job="$(dirname "$bundle")"
echo "I0101 strace line" > "${log}runsc.boot.txt"
case "$FAKE_MODE" in
  sleep) sleep 30;;
  *) echo '{"ok": true}' > "$job/output/report.json"; echo ST > "$job/output/model.safetensors"
     echo evil > "$job/output/other.txt";;
esac
"""


@pytest.fixture
def env(tmp_path, monkeypatch):
    root = tmp_path / "store"
    (root / "q").mkdir(parents=True)
    (root / "out").mkdir()
    (root / "out").chmod(0o700)
    model = root / "q" / "model.bin"
    model.write_bytes(DATA)
    fake = tmp_path / "runsc"
    fake.write_text(FAKE_RUNSC)
    fake.chmod(0o755)
    jobs = tmp_path / "jobs"
    jobs.mkdir()
    for name, value in (("RUNSC", str(fake)), ("JOBS_DIR", str(jobs)), ("RUNSC_ROOT", str(tmp_path / "rs")),
                        ("DPKG_QUERY", "/bin/true")):
        monkeypatch.setattr(sr, name, value)
    cfg = {"caller_uid": os.getuid(), "caller_gid": os.getgid(), "roots": [os.path.realpath(root)]}
    return cfg, root, model, jobs


def run(env, **kw):
    cfg, root, model, _ = env
    args = {"mode": "convert", "file": str(model), "sha256": SHA, "out_dir": str(root / "out"), "timeout": 20}
    args.update(kw)
    extra = {"memory_mb": args["memory_mb"]} if "memory_mb" in args else {}
    return sr.run_job(cfg, args["mode"], args["file"], args["sha256"], args["out_dir"], args["timeout"], **extra)


def test_happy_path_copies_only_fixed_outputs_and_cleans_up(env):
    cfg, root, _, jobs = env
    result = run(env)
    out = root / "out"
    assert sorted(p.name for p in out.iterdir()) == ["model.safetensors", "report.json", "result.json", "strace.log"]
    assert result["exit_code"] == 0 and not result["timed_out"] and "fake-1" in result["runsc"]["version"]
    assert json.loads((out / "result.json").read_text())["input_sha256"] == SHA
    assert list(jobs.iterdir()) == []                                 # job directory removed


def test_wrong_hash_is_refused_and_cleaned_up(env):
    _, root, _, jobs = env
    with pytest.raises(sr.Refused, match="sha256"):
        run(env, sha256="0" * 64)
    assert list(jobs.iterdir()) == [] and list((root / "out").iterdir()) == []


@pytest.mark.parametrize("bad", ["abc", "G" * 64, "A" * 64])
def test_malformed_hash_is_refused(env, bad):
    with pytest.raises(sr.Refused):
        run(env, sha256=bad)


def test_input_outside_the_roots_is_refused(env, tmp_path):
    other = tmp_path / "elsewhere.bin"
    other.write_bytes(DATA)
    with pytest.raises(sr.Refused, match="outside"):
        run(env, file=str(other))


def test_symlinked_input_is_refused(env):
    _, root, model, _ = env
    link = root / "q" / "link.bin"
    link.symlink_to(model)
    with pytest.raises(sr.Refused):
        run(env, file=str(link))


def test_symlinked_directory_that_leaves_the_roots_is_refused(env, tmp_path):
    _, root, _, _ = env
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "m.bin").write_bytes(DATA)
    (root / "q" / "dir").symlink_to(outside)
    with pytest.raises(sr.Refused, match="outside"):
        run(env, file=str(root / "q" / "dir" / "m.bin"))


def test_input_not_owned_by_the_caller_is_refused(env):
    cfg, root, model, _ = env
    with pytest.raises(sr.Refused, match="owned"):
        run((dict(cfg, caller_uid=cfg["caller_uid"] + 1), root, model, env[3]))


def test_non_regular_input_is_refused(env):
    _, root, _, _ = env
    fifo = root / "q" / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(sr.Refused, match="regular"):
        run(env, file=str(fifo))


def test_out_dir_must_be_private_and_inside_the_roots(env, tmp_path):
    _, root, _, _ = env
    (root / "out").chmod(0o777)
    with pytest.raises(sr.Refused, match="writable by others"):
        run(env)
    (root / "out").chmod(0o700)
    outside = tmp_path / "o"
    outside.mkdir(mode=0o700)
    with pytest.raises(sr.Refused, match="outside"):
        run(env, out_dir=str(outside))


def test_existing_result_file_is_never_overwritten(env):
    _, root, _, _ = env
    (root / "out" / "result.json").write_text("mine")
    with pytest.raises(FileExistsError):
        run(env)
    assert (root / "out" / "result.json").read_text() == "mine"


def test_timeout_kills_the_guest_and_still_cleans_up(env, monkeypatch):
    _, root, _, jobs = env
    monkeypatch.setenv("FAKE_MODE", "sleep")
    monkeypatch.setattr(sr, "tool_env", lambda: {"PATH": "/usr/bin:/bin", "FAKE_MODE": "sleep"})
    result = run(env, timeout=1)
    assert result["timed_out"] and result["exit_code"] is None
    assert list(jobs.iterdir()) == []


def test_generated_spec_is_unprivileged_and_isolated(tmp_path):
    spec = sr.build_spec("convert", tmp_path, "cid")
    proc = spec["process"]
    assert proc["user"] == {"uid": 65534, "gid": 65534} and proc["noNewPrivileges"] is True
    assert all(caps == [] for caps in proc["capabilities"].values())
    assert spec["root"]["readonly"] is True
    assert "network" in [n["type"] for n in spec["linux"]["namespaces"]]
    assert spec["linux"]["resources"]["memory"]["limit"] <= 2 << 30 and spec["linux"]["resources"]["pids"]["limit"]
    sources = {m["destination"]: m for m in spec["mounts"]}
    assert "ro" in sources["/input"]["options"] and "ro" in sources["/usr"]["options"]
    assert "noexec" in sources["/tmp"]["options"]
    assert {m["source"] for m in spec["mounts"] if m["type"] == "bind"} <= {"/usr", str(tmp_path / "input"),
                                                                              str(tmp_path / "output")}


def test_runsc_is_only_called_with_fixed_flags(tmp_path):
    argv = sr.runsc_argv(tmp_path, "cid")
    assert "--network=none" in argv and "run" in argv
    assert not any(a.startswith(("--rootless", "--ignore-cgroups", "--overlay")) for a in argv)
    assert "--ignore-cgroups" not in argv


def test_config_must_be_root_owned_and_not_writable(tmp_path):
    conf = tmp_path / "sandbox.conf"
    conf.write_text(json.dumps({"allowed_roots": [str(tmp_path)], "caller_uid": 1, "caller_gid": 1}))
    with pytest.raises(sr.InfraError):
        sr.load_config(str(conf))          # owned by the test user, not root
    assert stat.S_IMODE(conf.stat().st_mode) != 0o000


@pytest.mark.parametrize("roots", [[], ["/"], ["relative/path"]])
def test_config_roots_must_be_absolute_and_not_the_whole_disk(tmp_path, roots, monkeypatch):
    conf = tmp_path / "sandbox.conf"
    conf.write_text(json.dumps({"allowed_roots": roots, "caller_uid": 1, "caller_gid": 1}))
    monkeypatch.setattr(os, "fstat", lambda fd, real=os.fstat: type("S", (), {
        "st_uid": 0, "st_mode": 0o100644, "st_size": real(fd).st_size})())
    with pytest.raises(sr.InfraError):
        sr.load_config(str(conf))


def test_other_sudo_caller_is_refused(monkeypatch):
    monkeypatch.setenv("SUDO_UID", "4242")
    with pytest.raises(sr.Refused):
        sr.check_caller({"caller_uid": 1000}, euid=0)
    monkeypatch.setenv("SUDO_UID", "1000")
    sr.check_caller({"caller_uid": 1000}, euid=0)


# --- configurable memory limit: default 2 GiB, at most 12 GiB ----------------------------------------------------

def test_memory_defaults_to_2_gib_and_is_configurable_up_to_12_gib(tmp_path):
    assert sr.DEFAULT_MEMORY_MB == 2048 and sr.MAX_MEMORY_MB == 12288
    spec = sr.build_spec("observe", tmp_path, "cid")
    assert spec["linux"]["resources"]["memory"] == {"limit": 2 << 30, "swap": 2 << 30}
    big = sr.build_spec("observe", tmp_path, "cid", 12288)
    assert big["linux"]["resources"]["memory"] == {"limit": 12 << 30, "swap": 12 << 30}


@pytest.mark.parametrize("mb", [0, 63, 12289, 1 << 20, -5])
def test_memory_outside_the_allowed_range_is_refused(env, mb):
    with pytest.raises(sr.Refused, match="memory"):
        run(env, mode="observe", memory_mb=mb)


def test_requested_memory_is_recorded_in_the_result(env):
    _, root, _, _ = env
    (root / "out2").mkdir(mode=0o700)
    assert run(env, memory_mb=4096)["memory_mb"] == 4096
    assert run(env, out_dir=str(root / "out2"))["memory_mb"] == 2048
