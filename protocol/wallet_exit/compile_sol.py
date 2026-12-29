"""Compile pinned Solidity sources with solc 0.8.28."""

from __future__ import annotations

import subprocess
from pathlib import Path

from .compile_yul import find_solc_sol


def compile_contract(source_dir: Path, source_file: str, contract: str) -> tuple[bytes, bytes]:
    solc = find_solc_sol()
    proc = subprocess.run(
        [
            str(solc),
            "--optimize",
            "--bin",
            "--bin-runtime",
            str(source_dir / source_file),
        ],
        cwd=source_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr or proc.stdout)
    marker = f"======= {source_file}:{contract} ======="
    text = proc.stdout
    start = text.find(marker)
    if start < 0:
        raise RuntimeError(f"compiler output missing {contract}")
    chunk = text[start + len(marker) :]
    nxt = chunk.find("=======")
    if nxt >= 0:
        chunk = chunk[:nxt]
    binary = ""
    runtime = ""
    lines = chunk.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == "Binary:" and i + 1 < len(lines) and not binary:
            binary = lines[i + 1].strip()
        if line.strip() == "Binary of the runtime part:" and i + 1 < len(lines):
            runtime = lines[i + 1].strip()
    if not binary:
        raise RuntimeError(f"no init code for {contract}")
    return bytes.fromhex(binary), bytes.fromhex(runtime) if runtime else b""
