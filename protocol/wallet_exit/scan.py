"""Bytecode scan for SETSELFDELEGATE (0xA7), skipping PUSH immediates."""

from __future__ import annotations

SETSELFDELEGATE = 0xA7


def iter_opcodes(code: bytes):
    i = 0
    n = len(code)
    while i < n:
        op = code[i]
        yield i, op
        if 0x60 <= op <= 0x7F:
            i += 1 + (op - 0x5F)
        else:
            i += 1


def find_opcode(code: bytes, opcode: int) -> list[int]:
    return [pc for pc, op in iter_opcodes(code) if op == opcode]


def find_setselfdelegate(code: bytes) -> list[int]:
    return find_opcode(code, SETSELFDELEGATE)


def contains_setselfdelegate(code: bytes) -> bool:
    return bool(find_setselfdelegate(code))
