"""Compile fixture Yul objects with the pinned solc."""

from __future__ import annotations

import hashlib
import os
import platform
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / ".tools"

LINUX_AMD64 = {
    "solc-0.8.39": "b8b0642d46838575d3177628b685564b52f51f2aee546cb4dce781951d23c666",
    "solc-0.8.28": "9a0fb7e0db2c0641dbae1c5cc645dc686820c83af516226abb1c0a2f76636f25",
}
MACOS = {
    "solc-0.8.39": "6134d77c433e3b714b64b4101a6147cacff93d50137c0b66ab80825fb274ef51",
    "solc-0.8.28": "81515b0e53deaa266d549545ccaac0a5a96e6d4e8201c77f673b2c710976d9ea",
}


def supported_platform() -> str | None:
    system = platform.system()
    machine = platform.machine()
    if system == "Linux" and machine in {"x86_64", "amd64"}:
        return "linux-amd64"
    if system == "Darwin" and machine in {"x86_64", "amd64", "arm64"}:
        return "macos"
    return None


def pinned_hashes(name: str) -> set[str]:
    kind = supported_platform()
    if kind == "linux-amd64":
        return {LINUX_AMD64[name]}
    if kind == "macos":
        return {MACOS[name]}
    return {LINUX_AMD64[name], MACOS[name]}


def _checked(path: Path, name: str) -> Path:
    if not path.exists():
        raise RuntimeError(f"pinned solc not found: {path}. Run protocol/setup.sh.")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest not in pinned_hashes(name):
        raise RuntimeError(f"solc hash mismatch for {path}")
    return path


def _find(env_name: str, filename: str) -> Path:
    override = os.environ.get(env_name)
    if override:
        return _checked(Path(override), filename)
    if supported_platform() is None:
        raise RuntimeError(
            "pinned solc builds are published for linux-amd64 and macos. "
            f"Set {env_name} to an official binary whose sha256 matches a pinned build."
        )
    return _checked(TOOLS / filename, filename)


def find_solc() -> Path:
    return _find("WALLET_EXIT_SOLC_039", "solc-0.8.39")


def find_solc_sol() -> Path:
    return _find("WALLET_EXIT_SOLC_028", "solc-0.8.28")


def _compile_yul_bin(path: Path) -> bytes:
    solc = find_solc()
    proc = subprocess.run(
        [str(solc), "--strict-assembly", str(path), "--bin"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr or proc.stdout)
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return bytes.fromhex(lines[-1])


def compile_yul(path: Path) -> bytes:
    blob = _compile_yul_bin(path)
    marker = blob.find(b"\xfe")
    if marker < 0:
        raise RuntimeError(f"no runtime marker in {path}")
    return blob[marker + 1 :]


def compile_yul_init(path: Path) -> bytes:
    return _compile_yul_bin(path)


def compile_yul_source(source: str, name: str = "Generated.yul") -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        path.write_text(source)
        return compile_yul(path)
