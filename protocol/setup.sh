#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if python3 -m venv "$ROOT/.venv"; then
  # shellcheck disable=SC1091
  source "$ROOT/.venv/bin/activate"
  python3 -m pip install --upgrade pip
  python3 -m pip install -r "$ROOT/protocol/requirements.lock"
else
  echo "python venv is unavailable; installing into the current interpreter"
  rm -rf "$ROOT/.venv"
  python3 -m pip install --user -r "$ROOT/protocol/requirements.lock"
fi

python3 - << 'PY'
import hashlib
import os
import platform
import stat
import subprocess
from pathlib import Path

root = Path("protocol")
tools = root / ".tools"
tools.mkdir(parents=True, exist_ok=True)

builds = {
    "linux-amd64": {
        "solc-0.8.28": {
            "sha256": "9a0fb7e0db2c0641dbae1c5cc645dc686820c83af516226abb1c0a2f76636f25",
            "url": "https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v0.8.28+commit.7893614a",
        },
        "solc-0.8.39": {
            "sha256": "b8b0642d46838575d3177628b685564b52f51f2aee546cb4dce781951d23c666",
            "url": "https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v0.8.39+commit.ce47f2c8",
        },
    },
    "macos": {
        "solc-0.8.28": {
            "sha256": "81515b0e53deaa266d549545ccaac0a5a96e6d4e8201c77f673b2c710976d9ea",
            "url": "https://binaries.soliditylang.org/macosx-amd64/solc-macosx-amd64-v0.8.28+commit.7893614a",
        },
        "solc-0.8.39": {
            "sha256": "6134d77c433e3b714b64b4101a6147cacff93d50137c0b66ab80825fb274ef51",
            "url": "https://binaries.soliditylang.org/macosx-amd64/solc-macosx-amd64-v0.8.39+commit.ce47f2c8",
        },
    },
}
envs = {
    "solc-0.8.28": "WALLET_EXIT_SOLC_028",
    "solc-0.8.39": "WALLET_EXIT_SOLC_039",
}

system = platform.system()
machine = platform.machine()
if system == "Linux" and machine in {"x86_64", "amd64"}:
    platform_name = "linux-amd64"
elif system == "Darwin" and machine in {"x86_64", "amd64", "arm64"}:
    platform_name = "macos"
else:
    platform_name = None

def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def accepted(name: str) -> set[str]:
    if platform_name:
        return {builds[platform_name][name]["sha256"]}
    return {builds[kind][name]["sha256"] for kind in builds}

for name, env_name in envs.items():
    override = os.environ.get(env_name)
    dest = Path(override) if override else tools / name
    allowed = accepted(name)
    if dest.exists() and digest(dest) in allowed:
        dest.chmod(dest.stat().st_mode | stat.S_IEXEC)
        print(f"{name} matches")
        continue
    if override:
        raise SystemExit(f"{env_name} does not match a pinned hash for {name}")
    if platform_name is None:
        raise SystemExit(
            f"pinned {name} builds are the official linux-amd64 and macosx-amd64 binaries. "
            f"This host is {system} {machine}. "
            f"Set {env_name} to an official binary whose sha256 is one of {sorted(allowed)}."
        )
    pin = builds[platform_name][name]
    print(f"downloading {name}")
    subprocess.run(["curl", "-fsSL", "-o", str(dest), pin["url"]], check=True)
    dest.chmod(dest.stat().st_mode | stat.S_IEXEC)
    if digest(dest) != pin["sha256"]:
        dest.unlink()
        raise SystemExit(f"downloaded {name} does not match the pinned hash")
    print(f"{name} matches")
PY

echo "setup complete"
