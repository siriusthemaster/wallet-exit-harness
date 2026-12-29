import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
from ethereum_types.bytes import Bytes0
from ethereum_types.numeric import U64, U256, Uint

from wallet_exit.compile_yul import compile_yul_source
from wallet_exit.eels_chain import CHAIN_ID, LocalChain, low_s_proof, owner_exit_frames
from wallet_exit.harness import (
    NEXT,
    START_ETH,
    WALLET,
    _roles,
    _setup,
    _usable,
    check_manifest,
    report_matches_run,
)
from wallet_exit.keys import keypair
from wallet_exit.manifest import load_manifest

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / "fixtures" / "manifests"


def _signed_frames(sender, proofs, sender_frames, nonce, verify_data=b""):
    def build(proof_bytes):
        frames = []
        for index, (signer, _pk) in enumerate(proofs):
            claim = encode_claim(bytes(signer).rjust(32, b"\x00"), bytes(32))
            frames.append(
                Frame(
                    mode=FrameMode.PROOF,
                    flags=FrameFlag(0),
                    to=bytes.fromhex("00000000000000000000000000000000000081a1"),
                    gas_limits=GasLimits(execution=U64(100_000), state=U64(0)),
                    value=U256(0),
                    data=claim + proof_bytes[index],
                )
            )
        frames.append(
            Frame(
                mode=FrameMode.VERIFY,
                flags=FrameFlag(Uint(3)),
                to=Bytes0(),
                gas_limits=GasLimits(execution=U64(800_000), state=U64(200_000)),
                value=U256(0),
                data=verify_data,
            )
        )
        for data in sender_frames:
            frames.append(
                Frame(
                    mode=FrameMode.SENDER,
                    flags=FrameFlag(0),
                    to=Bytes0(),
                    gas_limits=GasLimits(execution=U64(800_000), state=U64(200_000)),
                    value=U256(0),
                    data=data,
                )
            )
        return frames

    draft = FrameTransaction(
        chain_id=CHAIN_ID,
        nonce_keys=(),
        nonce=U256(nonce),
        sender=sender,
        frames=tuple(build([bytes(65)] * len(proofs))),
        fees=TransactionFees(max_fee=Uint(10**16), max_priority_fee_per_gas=Uint(1)),
        blob_versioned_hashes=(),
    )
    digest = compute_frame_signature_hash(draft)
    return build([low_s_proof(pk, digest) for _signer, pk in proofs])


def _wallet(body: str) -> bytes:
    source = f'''
object "Obs" {{
  code {{ datacopy(0, dataoffset("runtime"), datasize("runtime")) return(0, datasize("runtime")) }}
  object "runtime" {{
    code {{
      if iszero(calldatasize()) {{
        let idx := verbatim_1i_1o(hex"b0", 0x0a)
        let mode := verbatim_2i_1o(hex"b3", idx, 0x02)
        if iszero(eq(mode, 1)) {{ revert(0, 0) }}
        mstore(0, shl(240, 0x2020))
        mstore(2, sload(0))
        mstore(34, 0)
        if iszero(verbatim_3i_1o(hex"b4", 0x81a1, 0, 66)) {{ revert(0, 0) }}
        verbatim_3i_0o(hex"aa", 0, 0, 3)
      }}
      {body}
    }}
  }}
}}
'''
    return compile_yul_source(source)


class ReleaseTests(unittest.TestCase):
    def test_zero_delegate_halts_and_leaves_account(self):
        owner_pk, owner = keypair("owner")
        runtime = _wallet("verbatim_1i_0o(hex\"a7\", 0)")
        chain = LocalChain()
        chain.deploy_runtime(WALLET, runtime)
        chain.delegate(owner, WALLET, START_ETH)
        chain.set_storage(owner, 0, int.from_bytes(owner, "big"))
        before = chain.code_of(owner)
        frames = owner_exit_frames(owner, owner, owner_pk, b"\x01", chain.account_nonce(owner))
        result = chain.send_frame(owner, frames)
        self.assertEqual(result.frame_status, ["1", "1", "0"])
        self.assertEqual(chain.code_of(owner), before)

    def test_call_and_delegatecall_helper(self):
        owner_pk, owner = keypair("owner")
        helper = compile_yul_source(
            '''
object "H" {
  code { datacopy(0, dataoffset("runtime"), datasize("runtime")) return(0, datasize("runtime")) }
  object "runtime" { code { verbatim_1i_0o(hex"a7", calldataload(4)) } }
}
'''
        )
        helper_addr = bytes.fromhex("77" * 20)
        call_runtime = _wallet(
            "mstore(0, shl(224, 0xb42652e9)) mstore(4, calldataload(4)) pop(call(gas(), 0x7777777777777777777777777777777777777777, 0, 0, 36, 0, 0))"
        )
        chain = LocalChain()
        chain.deploy_runtime(WALLET, call_runtime)
        chain.deploy_runtime(type(owner)(helper_addr), helper)
        chain.delegate(owner, WALLET, START_ETH)
        chain.set_storage(owner, 0, int.from_bytes(owner, "big"))
        data = bytes.fromhex("b42652e9") + bytes(NEXT).rjust(32, b"\x00")
        before = chain.code_of(owner)
        chain.send_frame(owner, owner_exit_frames(owner, owner, owner_pk, data, chain.account_nonce(owner)))
        self.assertEqual(chain.code_of(owner), before)

        delegate_runtime = _wallet(
            "mstore(0, shl(224, 0xb42652e9)) mstore(4, calldataload(4)) pop(delegatecall(gas(), 0x7777777777777777777777777777777777777777, 0, 36, 0, 0))"
        )
        chain = LocalChain()
        chain.deploy_runtime(WALLET, delegate_runtime)
        chain.deploy_runtime(type(owner)(helper_addr), helper)
        chain.delegate(owner, WALLET, START_ETH)
        chain.set_storage(owner, 0, int.from_bytes(owner, "big"))
        chain.send_frame(owner, owner_exit_frames(owner, owner, owner_pk, data, chain.account_nonce(owner)))
        self.assertEqual(chain.code_of(owner), b"\xef\x01\x01" + bytes(NEXT))

    def test_storage_change_is_not_an_exit(self):
        owner_pk, owner = keypair("owner")
        runtime = _wallet("sstore(4, 1)")
        chain = LocalChain()
        chain.deploy_runtime(WALLET, runtime)
        chain.delegate(owner, WALLET, START_ETH)
        chain.set_storage(owner, 0, int.from_bytes(owner, "big"))
        before = chain.code_of(owner)
        chain.send_frame(owner, owner_exit_frames(owner, owner, owner_pk, b"\x01", chain.account_nonce(owner)))
        self.assertEqual(chain.storage_of(owner, 4), 1)
        self.assertEqual(chain.code_of(owner), before)

    def test_key_rotation_is_not_an_exit(self):
        roles = _roles()
        manifest = load_manifest(MANIFESTS / "18-protocol-default-keyed.json")
        chain, _meta = _setup(manifest, roles)
        account = roles["owner"][1]
        before = chain.code_of(account)
        new_key = bytes(roles["stranger"][1]).rjust(32, b"\x00")
        data = b"\x01" + bytes.fromhex("00000000000000000000000000000000000081a1") + new_key
        frames = _signed_frames(
            account,
            [(account, roles["owner"][0]), (roles["stranger"][1], roles["stranger"][0])],
            [data],
            chain.account_nonce(account),
        )
        result = chain.send_frame(account, frames)
        self.assertEqual(result.frame_status[-1], "1")
        self.assertEqual(chain.code_of(account), before)
        self.assertEqual(chain.code_of(account)[-20:], bytes.fromhex("0000000000000000000000000000000000008141"))

    def test_two_delegation_changes_use_the_final_code(self):
        owner_pk, owner = keypair("owner")
        runtime = _wallet(
            'if eq(shr(224, calldataload(0)), 0xb42652e9) { verbatim_1i_0o(hex"a7", calldataload(4)) stop() } revert(0, 0)'
        )
        stop = bytes.fromhex("ff" * 20)
        chain = LocalChain()
        chain.deploy_runtime(WALLET, runtime)
        chain.deploy_runtime(stop, runtime)
        chain.delegate(owner, WALLET, START_ETH)
        chain.set_storage(owner, 0, int.from_bytes(owner, "big"))
        first = bytes.fromhex("b42652e9") + stop.rjust(32, b"\x00")
        second = bytes.fromhex("b42652e9") + bytes(NEXT).rjust(32, b"\x00")
        result = chain.send_frame(
            owner,
            _signed_frames(owner, [(owner, owner_pk)], [first, second], chain.account_nonce(owner)),
        )
        self.assertEqual(result.frame_status, ["1", "1", "1", "1"])
        self.assertEqual(chain.code_of(owner), b"\xef\x01\x01" + bytes(NEXT))

        helper = compile_yul_source(
            '''
object "H" {
  code { datacopy(0, dataoffset("runtime"), datasize("runtime")) return(0, datasize("runtime")) }
  object "runtime" {
    code { verbatim_1i_0o(hex"a7", 0xffffffffffffffffffffffffffffffffffffffff) }
  }
}
'''
        )
        reverting = _wallet(
            "pop(delegatecall(gas(), 0x7777777777777777777777777777777777777777, 0, 0, 0, 0)) revert(0, 0)"
        )
        chain = LocalChain()
        chain.deploy_runtime(WALLET, reverting)
        chain.deploy_runtime(bytes.fromhex("77" * 20), helper)
        chain.delegate(owner, WALLET, START_ETH)
        chain.set_storage(owner, 0, int.from_bytes(owner, "big"))
        reverted = chain.send_frame(
            owner,
            _signed_frames(owner, [(owner, owner_pk)], [b"\x01"], chain.account_nonce(owner)),
        )
        self.assertEqual(reverted.frame_status, ["1", "1", "0"])
        self.assertEqual(chain.code_of(owner), b"\xef\x01\x01" + bytes(WALLET))

    def test_empty_account_is_not_a_successful_exit(self):
        _pk, owner = keypair("owner")
        chain = LocalChain()
        usable, reason = _usable(chain, owner, owner)
        self.assertFalse(usable)
        self.assertIn("not an ECDSA-disabled delegation", reason)

    def test_delay_boundary(self):
        roles = _roles()
        manifest = load_manifest(MANIFESTS / "25-delayed-long.json")
        chain, meta = _setup(manifest, roles)
        account = roles["owner"][1]
        schedule = bytes.fromhex("7d86f627") + bytes(NEXT).rjust(32, b"\x00")
        chain.send_frame(account, owner_exit_frames(account, account, roles["owner"][0], schedule, chain.account_nonce(account)))
        chain.warp(259199)
        complete = bytes.fromhex("b01eb660")
        early = chain.send_frame(account, owner_exit_frames(account, account, roles["owner"][0], complete, chain.account_nonce(account)))
        self.assertNotEqual(early.frame_status, ["1", "1", "1"])
        self.assertEqual(chain.code_of(account), b"\xef\x01\x01" + bytes(WALLET))
        chain.warp(1)
        late = chain.send_frame(account, owner_exit_frames(account, account, roles["owner"][0], complete, chain.account_nonce(account)))
        self.assertEqual(late.frame_status, ["1", "1", "1"])
        self.assertEqual(chain.code_of(account), b"\xef\x01\x01" + bytes(NEXT))

    def test_reports_are_identical_and_bound_to_the_run(self):
        path = MANIFESTS / "01-open-exit.json"
        first = check_manifest(path)
        second = check_manifest(path)
        self.assertEqual(first, second)
        manifest = load_manifest(path)
        from wallet_exit.compile_yul import compile_yul
        runtime = compile_yul(ROOT / "fixtures" / "yul" / "OpenExit.yul")
        self.assertTrue(report_matches_run(first, manifest, runtime))
        bad = dict(first)
        bad["walletCodeHash"] = "00" * 32
        self.assertFalse(report_matches_run(bad, manifest, runtime))
        bad = dict(first)
        bad["pins"] = dict(first["pins"])
        bad["pins"]["eip7851"] = "00" * 20
        self.assertFalse(report_matches_run(bad, manifest, runtime))
        bad = dict(first)
        bad["scenarios"] = ["baseline"]
        self.assertFalse(report_matches_run(bad, manifest, runtime))
        self.assertIn("owner", first["pathReasons"])
        self.assertEqual(first["pins"]["executionSpecs"], "8f251b1893d798e4477fd5ffabb50683e4307d87")

    def _assert_mutation_fails(self, name: str):
        expected = json.loads((MANIFESTS / name).read_text())["expected"]
        report = check_manifest(MANIFESTS / name)
        matched = report["classification"] == expected["classification"]
        for key, value in expected.get("flags", {}).items():
            matched = matched and report["flags"].get(key) == value
        self.assertFalse(matched, name)

    def test_mutations_break_a_case(self):
        with patch("wallet_exit.harness._admin_scenarios", return_value=(False, None, [], False)):
            self._assert_mutation_fails("22-pause-block.json")
        with patch("wallet_exit.harness._replay_probe", return_value=(False, False, [])):
            self._assert_mutation_fails("38-replay-no-nonce.json")
        with patch("wallet_exit.harness._unsupported_reason", return_value=None):
            self._assert_mutation_fails("43-unsupported-opcode.json")

        from wallet_exit import harness as harness_module

        original_setup = harness_module._setup

        def setup_without_migration(manifest, roles):
            stripped = dict(manifest)
            stripped.pop("setupActions", None)
            return original_setup(stripped, roles)

        with patch("wallet_exit.harness._setup", side_effect=setup_without_migration):
            self._assert_mutation_fails("31-migrate-abab.json")

    def test_rotation_and_renounce_change_who_can_block(self):
        roles = _roles()
        manifest = load_manifest(MANIFESTS / "28-admin-rotate.json")
        chain, meta = _setup(manifest, roles)
        account = roles["owner"][1]
        rotate = bytes.fromhex("2ccec6a0") + bytes(roles["stranger"][1]).rjust(32, b"\x00")
        chain.send_frame(
            account,
            owner_exit_frames(account, roles["admin"][1], roles["admin"][0], rotate, chain.account_nonce(account)),
        )
        pause = bytes.fromhex("8456cb59")
        old = chain.send_frame(
            account,
            owner_exit_frames(account, roles["admin"][1], roles["admin"][0], pause, chain.account_nonce(account)),
        )
        self.assertNotEqual(old.frame_status, ["1", "1", "1"])
        new = chain.send_frame(
            account,
            owner_exit_frames(account, roles["stranger"][1], roles["stranger"][0], pause, chain.account_nonce(account)),
        )
        self.assertEqual(new.frame_status, ["1", "1", "1"])
        exit_data = bytes.fromhex("b42652e9") + bytes(NEXT).rjust(32, b"\x00")
        blocked = chain.send_frame(
            account,
            owner_exit_frames(account, account, roles["owner"][0], exit_data, chain.account_nonce(account)),
        )
        self.assertNotEqual(blocked.frame_status, ["1", "1", "1"])

    def test_two_approvals_in_either_order(self):
        report = check_manifest(MANIFESTS / "24-two-approval.json")
        usable = [item["ownerUsableAfter"] for item in report["scenarioResults"] if str(item["id"]).startswith("joint:")]
        self.assertEqual(usable, [True, True])
        self.assertFalse(report["ownerUsable"])
        self.assertFalse(report["adminUsable"])

    def test_executed_invalid_is_a_normal_failure(self):
        runtime = compile_yul_source(
            '''
object "InvalidExit" {
  code { datacopy(0, dataoffset("runtime"), datasize("runtime")) return(0, datasize("runtime")) }
  object "runtime" {
    code {
      if iszero(calldatasize()) {
        let idx := verbatim_1i_1o(hex"b0", 0x0a)
        let mode := verbatim_2i_1o(hex"b3", idx, 0x02)
        if iszero(eq(mode, 1)) { revert(0, 0) }
        mstore(0, shl(240, 0x2020))
        mstore(2, sload(0))
        mstore(34, 0)
        if iszero(verbatim_3i_1o(hex"b4", 0x81a1, 0, 66)) { revert(0, 0) }
        verbatim_3i_0o(hex"aa", 0, 0, 3)
      }
      switch shr(224, calldataload(0))
      case 0x5c36b186 { return(0, 0) }
      case 0xb42652e9 { invalid() }
      default { revert(0, 0) }
    }
  }
}
'''
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "invalid.json"
            path.write_text(
                json.dumps(
                    {
                        "id": "invalid-exit",
                        "runtime": "0x" + runtime.hex(),
                        "storage": [{"slot": "0x0", "value": "owner"}],
                        "control": {"auth": "frame-claim", "steps": [{"call": "ping"}]},
                        "owner": {"auth": "frame-claim", "steps": [{"call": "exit", "dest": "next"}]},
                    }
                )
            )
            report = check_manifest(path)
        self.assertTrue(report["control"]["ok"], report)
        self.assertEqual(report["classification"], "not_found_by_this_harness")
        self.assertIn(0xFE, report["evidence"]["owner"][0]["invalidOpcodes"])

    def test_undefined_opcode_is_inconclusive_and_named(self):
        report = check_manifest(MANIFESTS / "43-unsupported-opcode.json")
        self.assertEqual(report["classification"], "inconclusive")
        self.assertIn("0x0c", report["finding"])
        self.assertIn(0x0C, report["evidence"]["owner"][0]["invalidOpcodes"])

    def test_solidity_wallet_with_metadata_revert_is_not_found(self):
        from wallet_exit.compile_sol import compile_contract

        source = """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract RevertExit {
    fallback() external {
        assembly {
            if eq(shr(224, calldataload(0)), 0x5c36b186) { return(0, 0) }
            revert(0, 0)
        }
    }
}
"""
        prefix = compile_yul_source(
            """
object "Prefix" {
  code { datacopy(0, dataoffset("runtime"), datasize("runtime")) return(0, datasize("runtime")) }
  object "runtime" {
    code {
      if iszero(calldatasize()) {
        let idx := verbatim_1i_1o(hex"b0", 0x0a)
        let mode := verbatim_2i_1o(hex"b3", idx, 0x02)
        if iszero(eq(mode, 1)) { revert(0, 0) }
        mstore(0, shl(240, 0x2020))
        mstore(2, sload(0))
        mstore(34, 0)
        if iszero(verbatim_3i_1o(hex"b4", 0x81a1, 0, 66)) { revert(0, 0) }
        verbatim_3i_0o(hex"aa", 0, 0, 3)
        return(0, 0)
      }
      if eq(shr(224, calldataload(0)), 0x5c36b186) { return(0, 0) }
    }
  }
}
"""
        )
        with tempfile.TemporaryDirectory() as tmp:
            source_path = Path(tmp) / "RevertExit.sol"
            source_path.write_text(source)
            _init, solidity_runtime = compile_contract(Path(tmp), "RevertExit.sol", "RevertExit")
            self.assertTrue(solidity_runtime.endswith(solidity_runtime[solidity_runtime.index(b"\xfe\xa2\x64") :]))
            self.assertIn(b"\xfe\xa2\x64", solidity_runtime)
            runtime = prefix + solidity_runtime
            self.assertTrue(runtime.endswith(solidity_runtime))
            path = Path(tmp) / "revert.json"
            path.write_text(
                json.dumps(
                    {
                        "id": "solidity-revert",
                        "runtime": "0x" + runtime.hex(),
                        "storage": [{"slot": "0x0", "value": "owner"}],
                        "control": {"auth": "frame-claim", "steps": [{"call": "ping"}]},
                        "owner": {"auth": "frame-claim", "steps": [{"call": "exit", "dest": "next"}]},
                    }
                )
            )
            report = check_manifest(path)
        self.assertTrue(report["control"]["ok"], report)
        self.assertEqual(report["classification"], "not_found_by_this_harness", report.get("finding"))
        self.assertEqual(report["evidence"]["owner"][0].get("invalidOpcodes"), [])


if __name__ == "__main__":
    unittest.main()
