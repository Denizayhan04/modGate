"""OpenSSF model_signing, run as a subprocess from its own virtualenv (tools/venvs/model-signing/).

Nothing from model_signing is imported here (core stays stdlib-only). Key-based signatures only: the signer has no
identity beyond the key pair, so the public key's SHA-256 is recorded in the registry and checked on verification.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

DIST = "model-signing"
TIMEOUT_S = 600


class SignToolError(Exception):
    """model_signing could not be run, or refused."""


def tools_root() -> Path:
    env = os.environ.get("MODGATE_TOOLS_DIR")
    return Path(env) if env else Path(__file__).resolve().parents[3] / "tools"


class ModelSigningTool:
    def __init__(self, venv: Path | None = None, timeout: float = TIMEOUT_S):
        self.venv = Path(venv) if venv else tools_root() / "venvs" / DIST
        self.timeout = timeout
        self._version: str | None = None

    def _run(self, argv: list[str]) -> subprocess.CompletedProcess:
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": tempfile.gettempdir(),
               "PYTHONDONTWRITEBYTECODE": "1"}
        try:
            return subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout, env=env,
                                  check=False)
        except (OSError, subprocess.SubprocessError) as e:
            raise SignToolError(f"could not run {argv[0]}: {type(e).__name__}: {e}") from e

    def version(self) -> str:
        if self._version is None:
            r = self._run([str(self.venv / "bin" / "python"), "-I", "-c",
                           f"import importlib.metadata as m; print(m.version({DIST!r}))"])
            out = r.stdout.strip()
            ok = r.returncode == 0 and re.fullmatch(r"[0-9A-Za-z.+!_-]+", out)
            self._version = out if ok else "unknown"
        return self._version

    def describe(self) -> str:
        return f"{DIST}@{self.version()}"

    def _cli(self) -> str:
        return str(self.venv / "bin" / "model_signing")

    def keygen(self, private: Path, public: Path) -> None:
        """ECDSA P-256 key pair (PEM, PKCS8/SPKI); refuses to overwrite; the private key is mode 0600."""
        private, public = Path(private), Path(public)
        for p in (private, public):
            if p.exists():
                raise SignToolError(f"{p} already exists; refusing to overwrite")
        private.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        code = (
            "import sys, os\n"
            "from cryptography.hazmat.primitives import serialization as s\n"
            "from cryptography.hazmat.primitives.asymmetric import ec\n"
            "k = ec.generate_private_key(ec.SECP256R1())\n"
            "fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)\n"
            "with os.fdopen(fd, 'wb') as f:\n"
            "    f.write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))\n"
            "open(sys.argv[2], 'wb').write(k.public_key().public_bytes(s.Encoding.PEM, "
            "s.PublicFormat.SubjectPublicKeyInfo))\n")
        r = self._run([str(self.venv / "bin" / "python"), "-I", "-c", code, str(private), str(public)])
        if r.returncode != 0:
            raise SignToolError(f"key generation failed: {r.stderr.strip()[-300:]}")

    def sign(self, model_dir: Path, signature: Path, private_key: Path) -> None:
        signature.parent.mkdir(parents=True, exist_ok=True)
        r = self._run([self._cli(), "sign", "key", "--signature", str(signature), "--private_key",
                       str(private_key), "--no-ignore-git-paths", str(model_dir)])
        if r.returncode != 0 or not signature.is_file():
            raise SignToolError(f"model_signing sign failed (exit {r.returncode}): "
                                f"{(r.stderr or r.stdout).strip()[-400:]}")

    def verify(self, model_dir: Path, signature: Path, public_key: Path) -> str | None:
        """None when the signature matches the directory exactly, else the reason."""
        r = self._run([self._cli(), "verify", "key", "--signature", str(signature), "--public_key",
                       str(public_key), "--no-ignore-git-paths", str(model_dir)])
        if r.returncode == 0:
            return None
        return ((r.stderr or r.stdout).strip().splitlines() or [f"exit {r.returncode}"])[-1][:400]
