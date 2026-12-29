import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from wallet_exit.compile_yul import compile_yul
from wallet_exit.eels_chain import LocalChain, owner_exit_frames
from wallet_exit.harness import START_ETH, WALLET, check_manifest, run_suite
from wallet_exit.keys import keypair
from wallet_exit.manifest import ManifestError, load_manifest
from wallet_exit.scan import find_opcode, find_setselfdelegate

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / "fixtures" / "manifests"


def _cli(manifest: Path, out: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "wallet_exit", "check", "--manifest", str(manifest), "--out", str(out)],
        cwd=ROOT.parent,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
    )


class HarnessTests(unittest.TestCase):
    def test_scan_skips_push_immediate(self):
        code = bytes([0x60, 0xA7, 0xA7, 0x60, 0xAA, 0xAA])
        self.assertEqual(find_setselfdelegate(code), [2])
        self.assertEqual(find_opcode(code, 0xAA), [5])

    def test_owner_ecdsa_transaction_rejected_after_disable(self):
        owner_pk, owner = keypair("owner")
        chain = LocalChain()
        chain.delegate(owner, WALLET, 10**18)
        result = chain.send_call(owner_pk, owner, owner, b"")
        self.assertFalse(result.ok)
        self.assertIn("ECDSA-disabled", result.error or "")

    def test_txparam_signature_hash_is_undefined(self):
        source = """
object "Tx" {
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
      sstore(1, verbatim_1i_1o(hex"b0", 0x08))
    }
  }
}
"""
        owner_pk, owner = keypair("owner")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tx.yul"
            path.write_text(source)
            runtime = compile_yul(path)
        chain = LocalChain()
        chain.deploy_runtime(WALLET, runtime)
        chain.delegate(owner, WALLET, START_ETH)
        chain.set_storage(owner, 0, int.from_bytes(owner, "big"))
        frames = owner_exit_frames(owner, owner, owner_pk, b"\x01", chain.account_nonce(owner))
        result = chain.send_frame(owner, frames)
        self.assertEqual(result.frame_status, ["1", "1", "0"])
        self.assertEqual(chain.storage_of(owner, 1), 0)

    def test_malformed_manifests_are_rejected(self):
        control = {"auth": "frame-claim", "steps": [{"data": "0x"}]}
        cases = [
            "{",
            json.dumps({"id": "x", "kind": "wallet"}),
            json.dumps([]),
            json.dumps({"id": "x", "kind": "nope", "owner": {"auth": "frame-claim", "steps": []}, "control": control}),
            json.dumps(
                {
                    "id": "x",
                    "runtime": "0xzz",
                    "owner": {"auth": "frame-claim", "steps": [{"data": "0x"}]},
                    "control": control,
                }
            ),
            json.dumps(
                {
                    "id": "x",
                    "runtime": "0x00",
                    "owner": {"auth": "frame-claim", "steps": [{"data": "0x{{unknown}}"}]},
                    "control": control,
                }
            ),
            json.dumps(
                {
                    "id": "x",
                    "runtime": "0x00",
                    "owner": {"auth": "magic", "steps": []},
                    "control": control,
                }
            ),
            json.dumps(
                {
                    "id": "x",
                    "runtime": "0x00",
                    "owner": {"auth": "frame-claim", "steps": [{"data": "0x"}]},
                }
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for index, body in enumerate(cases):
                path = Path(tmp) / f"bad-{index}.json"
                path.write_text(body)
                with self.assertRaises(ManifestError):
                    load_manifest(path)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{}")
            out = Path(tmp) / "bad-report.json"
            proc = _cli(bad, out)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            report = json.loads(out.read_text())
            self.assertEqual(report["exitCode"], 2)

            good = MANIFESTS / "01-open-exit.json"
            out = Path(tmp) / "good-report.json"
            proc = _cli(good, out)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            miss = MANIFESTS / "03-no-exit.json"
            out = Path(tmp) / "miss-report.json"
            proc = _cli(miss, out)
            # The fixture declares an expected class, so a matching miss is success for the suite.
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            raw = json.loads(miss.read_text())
            raw.pop("expected")
            team = Path(tmp) / "team-miss.json"
            team.write_text(json.dumps(raw))
            out = Path(tmp) / "team-miss-report.json"
            proc = _cli(team, out)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = json.loads(out.read_text())
            self.assertEqual(report["exitCode"], 1)
            self.assertEqual(report["classification"], "not_found_by_this_harness")
            self.assertFalse(report["cleanOwnerExit"])
            self.assertTrue(report["control"]["ownerOk"])

            broken = {
                "id": "broken-setup",
                "runtime": "0x60006000fd",
                "control": {"auth": "frame-claim", "steps": [{"data": "0x"}]},
                "owner": {"auth": "frame-claim", "steps": [{"data": "0x"}]},
            }
            broken_path = Path(tmp) / "broken.json"
            broken_path.write_text(json.dumps(broken))
            out = Path(tmp) / "broken-report.json"
            proc = _cli(broken_path, out)
            self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
            report = json.loads(out.read_text())
            self.assertEqual(report["exitCode"], 3)
            self.assertEqual(report["classification"], "inconclusive")
            self.assertNotEqual(report["classification"], "not_found_by_this_harness")

    def test_wallet_team_manifest_needs_no_harness_edit(self):
        runtime = check_manifest(MANIFESTS / "01-open-exit.json")
        self.assertEqual(runtime["classification"], "exit_with_owner_keys")
        code = compile_yul(ROOT / "fixtures" / "yul" / "OpenExit.yul").hex()
        with tempfile.TemporaryDirectory() as tmp:
            manifest = {
                "id": "team-wallet",
                "runtime": "0x" + code,
                "storage": [{"slot": "0x0", "value": "owner"}],
                "control": {
                    "auth": "frame-claim",
                    "steps": [{"data": "0xb42652e9{{next}}"}],
                },
                "owner": {
                    "auth": "frame-claim",
                    "steps": [{"data": "0xb42652e9{{next}}"}],
                },
            }
            path = Path(tmp) / "wallet.json"
            path.write_text(json.dumps(manifest))
            accepted = dict(manifest)
            accepted["recovery"] = {
                "auth": "frame-claim",
                "steps": [{"data": "0x30df47af{{sink}}"}],
            }
            recovery_path = Path(tmp) / "recovery.json"
            recovery_path.write_text(json.dumps(accepted))
            load_manifest(recovery_path)
            report = check_manifest(path)
            self.assertTrue(report["cleanOwnerExit"], report)
            self.assertEqual(report["classification"], "exit_with_owner_keys")
            self.assertEqual(report["funds"]["ethLost"], 0)
            self.assertEqual(report["funds"]["tokenLost"], 0)
            self.assertTrue(report["control"]["ownerOk"])

    def test_adversarial_flags(self):
        cases = {
            "06-strand-exit.json": ("exit_with_owner_keys", {"strands_funds": True}),
            "11-revert-after-delegate.json": ("not_found_by_this_harness", {"strands_funds": False}),
            "12-fake-success.json": ("not_found_by_this_harness", {"strands_funds": False}),
            "14-token-strand.json": ("exit_with_owner_keys", {"strands_funds": True}),
            "15-lockup-exit.json": ("exit_with_owner_keys", {"strands_funds": True}),
            "17-reenter-exit.json": ("exit_with_owner_keys", {"stranger_can_redelegate": False}),
            "21-appear-strand.json": ("not_found_by_this_harness", {"strands_funds": True}),
        }
        for name, (classification, flags) in cases.items():
            report = check_manifest(MANIFESTS / name)
            self.assertEqual(report["classification"], classification, name)
            self.assertTrue(report["control"]["ok"], name)
            for key, value in flags.items():
                self.assertEqual(report["flags"][key], value, name)
        revert = check_manifest(MANIFESTS / "11-revert-after-delegate.json")
        self.assertEqual(revert["evidence"]["owner"][0]["frameStatus"], ["1", "1", "0"])
        fake = check_manifest(MANIFESTS / "12-fake-success.json")
        self.assertEqual(fake["evidence"]["owner"][0]["frameStatus"], ["1", "1", "1"])
        self.assertEqual(fake["evidence"]["owner"][0]["indicatorBefore"], fake["evidence"]["owner"][0]["indicatorAfter"])
        appear = check_manifest(MANIFESTS / "21-appear-strand.json")
        self.assertEqual(appear["funds"]["tokenLost"], 10**18)
        self.assertEqual(appear["funds"]["adminToken"], 10**18)
        token = check_manifest(MANIFESTS / "14-token-strand.json")
        self.assertEqual(token["funds"]["adminToken"], 10**18)
        lockup = check_manifest(MANIFESTS / "15-lockup-exit.json")
        self.assertFalse(lockup["recovery"]["moved"])

    def test_suite_matches_expected_classes(self):
        report = run_suite(MANIFESTS)
        self.assertTrue(report["ok"], report["mismatches"])
        self.assertEqual(len(report["results"]), 43)
        self.assertFalse(report["execution"]["modelled"])
        ids = {item["id"] for item in report["results"]}
        self.assertIn("open-exit", ids)
        self.assertIn("pause-block", ids)
        self.assertIn("replay-nonce", ids)
        self.assertIn("unsupported-opcode", ids)
        by_id = {item["id"]: item for item in report["results"]}
        adapted = by_id["keystore-default-adapted"]
        self.assertEqual(adapted["classification"], "exit_with_owner_keys")
        self.assertTrue(adapted["control"]["ownerOk"])
        self.assertIn("Adapted case", adapted["finding"])
        unkeyed = by_id["protocol-default-unkeyed"]
        self.assertEqual(unkeyed["classification"], "inconclusive")
        self.assertFalse(unkeyed["control"]["ok"])
        for item in report["results"]:
            if item["classification"] == "not_found_by_this_harness":
                self.assertTrue(item["control"]["ok"], item["id"])


if __name__ == "__main__":
    unittest.main()
