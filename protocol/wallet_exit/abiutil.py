"""Minimal ABI helpers for the entry points the harness calls."""

from __future__ import annotations

from ethereum.crypto.hash import keccak256


def selector(signature: str) -> bytes:
    return keccak256(signature.encode())[:4]


def word(value: int) -> bytes:
    return int(value).to_bytes(32, "big")


def addr_word(address: bytes) -> bytes:
    return bytes(address).rjust(32, b"\x00")


def encode_exit(dest: bytes) -> bytes:
    return selector("exit(address)") + addr_word(dest)


def encode_schedule(dest: bytes) -> bytes:
    return selector("scheduleExit(address)") + addr_word(dest)


def encode_complete() -> bytes:
    return selector("completeExit()")


def encode_exit_with_sig(dest: bytes, v: int, r: bytes, s: bytes) -> bytes:
    return selector("exitWithSig(address,uint8,bytes32,bytes32)") + addr_word(dest) + word(v) + r + s


