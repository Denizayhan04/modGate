"""tools/setup_sandbox.sh --print must show the commands, change nothing and need no root."""
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).parents[1] / "tools" / "setup_sandbox.sh"


def run(*args):
    return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_print_shows_every_stage_and_runs_nothing():
    r = run("--print")
    assert r.returncode == 0, r.stderr
    for text in ("apt-get install -y runsc", "gpg --show-keys", "runsc-version.txt", "/var/lib/modgate/jobs"):
        assert text in r.stdout


def test_real_run_needs_root():
    import os
    if os.geteuid() == 0:
        return
    r = run("runsc")
    assert r.returncode == 1 and "sudo" in r.stderr


def test_unknown_stage_is_an_error():
    r = run("--print", "nonsense")
    assert r.returncode == 1 and "unknown stage" in r.stderr


def test_wrapper_stage_shows_the_sudoers_rule_and_validates_it():
    r = run("--print", "--store", "/data/store", "wrapper")
    assert r.returncode == 0, r.stderr
    assert "NOPASSWD: /usr/local/sbin/modgate-sandbox-run" in r.stdout
    assert "visudo -cf" in r.stdout and 'allowed_roots": ["/data/store"]' in r.stdout
    assert "ALL=(root)" in r.stdout and "ALL=(ALL)" not in r.stdout


def test_rootfs_stage_is_root_owned_and_verified_against_the_manifest():
    r = run("--print", "rootfs")
    assert r.returncode == 0, r.stderr
    assert "chown -R -h root:root /var/lib/modgate/rootfs.new" in r.stdout
    assert "sha256sum --quiet -c opt/modgate-guest/MANIFEST.sha256" in r.stdout
