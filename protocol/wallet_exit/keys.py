"""Deterministic fixture keys. Secrets stay in process and are never written to reports."""

from __future__ import annotations

from ethereum.crypto.hash import keccak256
from ethereum.state import Address
from spec256k1 import PrivateKey


def secret_for(label: str) -> bytes:
    secret = keccak256(b"wallet-exit-fixture/" + label.encode())
    if int.from_bytes(secret, "big") == 0:
        raise RuntimeError("derived zero secret")
    return secret


def keypair(label: str) -> tuple[PrivateKey, Address]:
    pk = PrivateKey(secret_for(label))
    raw = pk.public_key.format(False)[1:]
    return pk, Address(keccak256(raw)[12:])


def sign_digest(pk: PrivateKey, digest: bytes) -> tuple[int, bytes, bytes]:
    sig = pk.sign_recoverable(digest)
    v = sig[64] + 27
    return v, sig[0:32], sig[32:64]
