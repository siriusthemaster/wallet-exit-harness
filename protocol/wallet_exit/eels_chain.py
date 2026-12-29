"""Local Bogota execution using ethereum/execution-specs.

This is the Hegota reference implementation at the pinned commit. It executes
SETSELFDELEGATE (0xA7), 0xef0101 delegation, and EIP-8141 frame transactions.
It is a local state transition, not a public network.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ethereum.crypto.elliptic_curve import SECP256K1N
from ethereum.trace import OpException
from ethereum.crypto.hash import keccak256
from ethereum.merkle_patricia_trie import trie_get
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum.state_mpt import State, apply_changes_to_state, set_account, set_storage, store_code
from ethereum_rlp import rlp
from ethereum_types.bytes import Bytes0
from ethereum_types.numeric import U64, U256, Uint
from spec256k1 import PrivateKey

from ethereum.forks.bogota.blocks import FrameTransactionReceipt, Receipt, decode_receipt
from ethereum.forks.bogota.block_access_lists import BlockAccessListBuilder
from ethereum.forks.bogota.fork import process_transaction
from ethereum.forks.bogota.state_tracker import BlockState, extract_block_diff
from ethereum.forks.bogota.transactions import FeeMarketTransaction, signing_hash_1559
from ethereum.forks.bogota.transactions.frame_transaction import (
    Frame,
    FrameFlag,
    FrameMode,
    FrameTransaction,
    GasLimits,
    TransactionFees,
    compute_frame_signature_hash,
    encode_claim,
)
from ethereum.forks.bogota.vm import BlockEnvironment, BlockOutput
from ethereum.forks.bogota.vm import interpreter as bogota_interpreter
from ethereum.forks.bogota.vm.exceptions import InvalidOpcode

CHAIN_ID = U64(31337)
DISABLED_PREFIX = b"\xef\x01\x01"
ENABLED_PREFIX = b"\xef\x01\x00"
SECP256K1_VERIFIER = Address(bytes.fromhex("00000000000000000000000000000000000081a1"))
DEFAULT_ACCOUNT = Address(bytes.fromhex("0000000000000000000000000000000000008141"))
KEY_SLOT = 0x4CF110AF0614B7ABFDF5BFD60516D2AF6541BC1D8BEA938B4179B8D8C495C500
SECP_N = int(SECP256K1N)
COINBASE = Address(b"\x00" * 20)
DESIGNATED_INVALID = 0xFE

_EXECUTED_INVALID: list[int] = []
_TRACE_HOOKED = False
_ORIGINAL_TRACE = bogota_interpreter.evm_trace


def _record_trace(evm, event) -> None:
    if isinstance(event, OpException) and isinstance(event.error, InvalidOpcode):
        _EXECUTED_INVALID.append(int(event.error.code))
    _ORIGINAL_TRACE(evm, event)


def _install_opcode_hook() -> None:
    global _TRACE_HOOKED
    if _TRACE_HOOKED:
        return
    bogota_interpreter.evm_trace = _record_trace
    _TRACE_HOOKED = True


def _begin_opcode_capture() -> None:
    _install_opcode_hook()
    _EXECUTED_INVALID.clear()


def _captured_invalid_opcodes() -> list[int]:
    return list(_EXECUTED_INVALID)


def _nonce_bytes(nonce: int) -> bytes:
    if nonce == 0:
        return b""
    return nonce.to_bytes((nonce.bit_length() + 7) // 8, "big")


def create_address(sender: Address, nonce: int) -> Address:
    return Address(keccak256(rlp.encode([bytes(sender), _nonce_bytes(nonce)]))[12:])


def indicator(delegate: Address, disabled: bool = True) -> bytes:
    prefix = DISABLED_PREFIX if disabled else ENABLED_PREFIX
    return prefix + bytes(delegate)


@dataclass
class CallResult:
    ok: bool
    error: str | None
    gas_note: str
    fee: int = 0
    gas_used: int = 0
    created: Address | None = None
    frame_status: list[str] | None = None
    payer: str | None = None
    invalid_opcodes: list[int] = field(default_factory=list)


class LocalChain:
    def __init__(self) -> None:
        self.state = State()
        self.time = 1_700_000_000
        self.number = 1
        self.nonces: dict[Address, int] = {}

    def _put_code(self, address: Address, code: bytes, balance: int = 0, nonce: int = 0) -> None:
        code_hash = EMPTY_CODE_HASH if code == b"" else store_code(self.state, code)
        set_account(
            self.state,
            address,
            Account(nonce=Uint(nonce), balance=U256(balance), code_hash=code_hash),
        )
        self.nonces[address] = nonce

    def ensure_eoa(self, address: Address, balance: int = 10**18) -> None:
        if self.state.get_account_optional(address) is None:
            self._put_code(address, b"", balance=balance, nonce=0)

    def deploy_runtime(self, address: Address, runtime: bytes) -> None:
        self._put_code(address, runtime, balance=0, nonce=1)

    def delegate(self, account: Address, wallet: Address, balance: int) -> None:
        self._put_code(account, indicator(wallet), balance=balance, nonce=0)

    def set_storage(self, address: Address, slot: int, value: int) -> None:
        if self.state.get_account_optional(address) is None:
            raise RuntimeError("storage write to missing account")
        key = slot.to_bytes(32, "big")
        set_storage(self.state, address, key, U256(value))

    def code_of(self, address: Address) -> bytes:
        acct = self.state.get_account_optional(address)
        if acct is None:
            return b""
        return self.state.get_code(acct.code_hash)

    def balance_of(self, address: Address) -> int:
        acct = self.state.get_account_optional(address)
        if acct is None:
            return 0
        return int(acct.balance)

    def storage_of(self, address: Address, slot: int) -> int:
        key = slot.to_bytes(32, "big")
        return int(self.state.get_storage(address, key))

    def warp(self, seconds: int) -> None:
        self.time += seconds
        self.number += 1

    def _env(self) -> tuple[BlockEnvironment, BlockOutput, BlockState]:
        block_state = BlockState(pre_state=self.state)
        env = BlockEnvironment(
            chain_id=CHAIN_ID,
            state=block_state,
            block_gas_limit=Uint(30_000_000),
            block_hashes=[],
            coinbase=Address(b"\x00" * 20),
            number=Uint(self.number),
            base_fee_per_gas=Uint(1),
            time=U256(self.time),
            prev_randao=b"\x00" * 32,
            excess_blob_gas=U64(0),
            parent_beacon_block_root=b"\x00" * 32,
            block_access_list_builder=BlockAccessListBuilder(),
            slot_number=U64(self.number),
        )
        return env, BlockOutput(), block_state

    def _commit(self, block_state: BlockState) -> None:
        diff = extract_block_diff(block_state)
        apply_changes_to_state(self.state, diff)
        self.number += 1

    def send_call(self, pk: PrivateKey, sender: Address, to: Address | None, data: bytes, gas: int = 1_500_000) -> CallResult:
        self.ensure_eoa(sender)
        nonce = self.nonces.get(sender, 0)
        unsigned = dict(
            chain_id=CHAIN_ID,
            nonce=U256(nonce),
            max_priority_fee_per_gas=Uint(1),
            max_fee_per_gas=Uint(10),
            gas=Uint(gas),
            to=Bytes0() if to is None else to,
            value=U256(0),
            data=data,
            access_list=(),
        )
        draft = FeeMarketTransaction(**unsigned, y_parity=U256(0), r=U256(0), s=U256(0))
        sig = pk.sign_recoverable(signing_hash_1559(draft))
        tx = FeeMarketTransaction(
            **unsigned,
            y_parity=U256(sig[64]),
            r=U256.from_be_bytes(sig[0:32]),
            s=U256.from_be_bytes(sig[32:64]),
        )
        env, out, block_state = self._env()
        coinbase_before = self.balance_of(COINBASE)
        _begin_opcode_capture()
        try:
            process_transaction(env, out, tx, Uint(0))
        except Exception as exc:  # admission failure, including ECDSA-disabled sender
            return CallResult(False, f"{type(exc).__name__}: {exc}", "not included", invalid_opcodes=_captured_invalid_opcodes())
        self._commit(block_state)
        self.nonces[sender] = nonce + 1
        receipt = decode_receipt(trie_get(out.receipts_trie, out.receipt_keys[-1]))
        gas_used = int(receipt.cumulative_gas_used) if isinstance(receipt, Receipt) else 0
        # Local blocks use base fee 1 and priority fee 1. The base fee is burned.
        fee = gas_used * 2
        created = create_address(sender, nonce) if to is None else None
        opcodes = _captured_invalid_opcodes()
        if not isinstance(receipt, Receipt) or not receipt.succeeded:
            return CallResult(False, "execution reverted", "included", fee, gas_used, created, invalid_opcodes=opcodes)
        return CallResult(True, None, "included", fee, gas_used, created, invalid_opcodes=opcodes)

    def deploy(self, pk: PrivateKey, sender: Address, initcode: bytes, gas: int = 20_000_000) -> CallResult:
        return self.send_call(pk, sender, None, initcode, gas=gas)

    def account_nonce(self, address: Address) -> int:
        acct = self.state.get_account_optional(address)
        if acct is None:
            return 0
        return int(acct.nonce)

    def send_frame(
        self,
        sender: Address,
        frames: list[Frame],
        max_fee: int = 10**16,
    ) -> CallResult:
        nonce = self.account_nonce(sender)
        tx = FrameTransaction(
            chain_id=CHAIN_ID,
            nonce_keys=(),
            nonce=U256(nonce),
            sender=sender,
            frames=tuple(frames),
            fees=TransactionFees(max_fee=Uint(max_fee), max_priority_fee_per_gas=Uint(1)),
            blob_versioned_hashes=(),
        )
        env, out, block_state = self._env()
        coinbase_before = self.balance_of(COINBASE)
        _begin_opcode_capture()
        try:
            process_transaction(env, out, tx, Uint(0))
        except Exception as exc:
            return CallResult(False, f"{type(exc).__name__}: {exc}", "not included", invalid_opcodes=_captured_invalid_opcodes())
        self._commit(block_state)
        self.nonces[sender] = self.account_nonce(sender)
        receipt = decode_receipt(trie_get(out.receipts_trie, out.receipt_keys[-1]))
        opcodes = _captured_invalid_opcodes()
        if not isinstance(receipt, FrameTransactionReceipt):
            return CallResult(False, "missing frame receipt", "included", invalid_opcodes=opcodes)
        gas_used = int(receipt.cumulative_gas_used)
        fee = gas_used * 2
        statuses = [str(item.status) for item in receipt.frame_receipts]
        payer = bytes(receipt.payer).hex()
        failed = [status for status in statuses if "SUCCESS" not in status.upper() and status not in {"1", "FrameStatus.SUCCESS"}]
        error = None if not failed else "frame status " + ",".join(statuses)
        return CallResult(error is None, error, "included", fee, gas_used, None, statuses, payer, opcodes)


def make_frame(mode: str, flags: int, to, data: bytes, execution: int = 500_000, state: int = 100_000) -> Frame:
    mode_map = {
        "default": FrameMode.DEFAULT,
        "verify": FrameMode.VERIFY,
        "sender": FrameMode.SENDER,
        "proof": FrameMode.PROOF,
    }
    return Frame(
        mode=mode_map[mode],
        flags=FrameFlag(Uint(flags)),
        to=to,
        gas_limits=GasLimits(execution=U64(execution), state=U64(state)),
        value=U256(0),
        data=data,
    )


def digest_exit(account: Address, dest: Address, nonce: int) -> bytes:
    return keccak256(bytes(account).rjust(32, b"\x00") + bytes(dest).rjust(32, b"\x00") + nonce.to_bytes(32, "big"))


def digest_bound(chain_id: int, account: Address, dest: Address, nonce: int | None) -> bytes:
    parts = (
        int(chain_id).to_bytes(32, "big")
        + bytes(account).rjust(32, b"\x00")
        + bytes(dest).rjust(32, b"\x00")
    )
    if nonce is not None:
        parts += int(nonce).to_bytes(32, "big")
    return keccak256(parts)


def low_s_proof(pk: PrivateKey, digest: bytes) -> bytes:
    sig = pk.sign_recoverable(digest)
    r = int.from_bytes(sig[0:32], "big")
    s = int.from_bytes(sig[32:64], "big")
    v = sig[64]
    if s > SECP_N // 2:
        s = SECP_N - s
        v ^= 1
    return bytes([v]) + r.to_bytes(32, "big") + s.to_bytes(32, "big")


def owner_exit_frames(
    sender: Address,
    signer: Address,
    pk: PrivateKey,
    sender_data: bytes,
    nonce: int,
    verify_data: bytes = b"",
) -> list[Frame]:
    claim = encode_claim(bytes(signer).rjust(32, b"\x00"), bytes(32))

    def build(proof: bytes) -> tuple[Frame, ...]:
        return (
            Frame(
                mode=FrameMode.PROOF,
                flags=FrameFlag(0),
                to=SECP256K1_VERIFIER,
                gas_limits=GasLimits(execution=U64(100_000), state=U64(0)),
                value=U256(0),
                data=claim + proof,
            ),
            Frame(
                mode=FrameMode.VERIFY,
                flags=FrameFlag(Uint(3)),
                to=Bytes0(),
                gas_limits=GasLimits(execution=U64(800_000), state=U64(200_000)),
                value=U256(0),
                data=verify_data,
            ),
            Frame(
                mode=FrameMode.SENDER,
                flags=FrameFlag(0),
                to=Bytes0(),
                gas_limits=GasLimits(execution=U64(800_000), state=U64(200_000)),
                value=U256(0),
                data=sender_data,
            ),
        )

    draft = FrameTransaction(
        chain_id=CHAIN_ID,
        nonce_keys=(),
        nonce=U256(nonce),
        sender=sender,
        frames=build(bytes(65)),
        fees=TransactionFees(max_fee=Uint(10**16), max_priority_fee_per_gas=Uint(1)),
        blob_versioned_hashes=(),
    )
    proof = low_s_proof(pk, compute_frame_signature_hash(draft))
    return list(build(proof))


def open_exit_frames(sender_data: bytes, verify_data: bytes = b"") -> list[Frame]:
    return [
        make_frame("verify", 3, Bytes0(), verify_data, execution=800_000, state=200_000),
        make_frame("sender", 0, Bytes0(), sender_data, execution=800_000, state=200_000),
    ]
