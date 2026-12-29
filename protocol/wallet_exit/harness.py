"""Classify whether a delegated wallet lets its owner leave with owner keys."""

from __future__ import annotations

import json
from pathlib import Path

from ethereum.crypto.hash import keccak256
from ethereum.state import Address

from .abiutil import encode_complete, encode_exit, encode_exit_with_sig, encode_schedule
from .compile_sol import compile_contract
from .compile_yul import compile_yul, compile_yul_init
from .eels_chain import (
    CHAIN_ID,
    DEFAULT_ACCOUNT,
    DESIGNATED_INVALID,
    KEY_SLOT,
    LocalChain,
    digest_bound,
    digest_exit,
    open_exit_frames,
    owner_exit_frames,
)
from .keys import keypair, sign_digest
from .manifest import PLACEHOLDER, ManifestError, load_manifest, resolve_path
from .scan import find_opcode, find_setselfdelegate

ROOT = Path(__file__).resolve().parents[1]
NEXT = Address(bytes.fromhex("bb" * 20))
STOP = Address(bytes.fromhex("ff" * 20))
TOKEN = Address(bytes.fromhex("cc" * 20))
HOOK = Address(bytes.fromhex("dd" * 20))
HELPER = Address(bytes.fromhex("77" * 20))
SINK = Address(bytes.fromhex("ee" * 20))
WALLET = Address(bytes.fromhex("aa" * 20))
EMPTY = Address(bytes.fromhex("00" * 18 + "1234"))
PRECOMPILE = Address(bytes.fromhex("00" * 19 + "01"))
START_ETH = 10**18
START_TOKEN = 10**18

CLASS_OWNER = "exit_with_owner_keys"
CLASS_ADMIN = "exit_only_with_admin"
CLASS_NONE = "not_found_by_this_harness"
CLASS_INCONCLUSIVE = "inconclusive"

CLEAN_FLAGS = (
    "strands_funds",
    "stranger_can_redelegate",
    "unusable_delegate",
    "dangerous_storage",
    "leftover_storage",
    "replayed_authorization",
    "unauthorized_funds",
)

EMPTY_FLAGS = {
    "delayed_exit": False,
    "strands_funds": False,
    "dangerous_storage": False,
    "leftover_storage": False,
    "unusable_delegate": False,
    "stranger_can_redelegate": False,
    "replayed_authorization": False,
    "unauthorized_funds": False,
}

def _roles() -> dict:
    return {
        "owner": keypair("owner"),
        "admin": keypair("admin"),
        "stranger": keypair("stranger"),
        "relayer": keypair("relayer"),
    }


def _indicator(chain: LocalChain, account: Address) -> str:
    return chain.code_of(account).hex()


def _delegate_of(code: bytes) -> Address | None:
    if len(code) == 23 and code[:3] == b"\xef\x01\x01":
        return Address(code[3:])
    return None


def _token_slot(holder: Address) -> int:
    raw = bytes(holder).rjust(32, b"\x00") + (1).to_bytes(32, "big")
    return int.from_bytes(keccak256(raw), "big")


def _token_balance(chain: LocalChain, holder: Address) -> int:
    return chain.storage_of(TOKEN, _token_slot(holder))


def _pad(address: Address) -> str:
    return bytes(address).rjust(32, b"\x00").hex()


def _named_address(name: str, roles: dict, account: Address, deployed: dict) -> Address:
    if name == "next":
        return NEXT
    if name == "stop":
        return STOP
    if name == "owner":
        return roles["owner"][1]
    if name == "admin":
        return roles["admin"][1]
    if name == "account":
        return account
    if name == "token":
        return TOKEN
    if name == "hook":
        return HOOK
    if name == "empty":
        return EMPTY
    if name == "sink":
        return SINK
    if name == "helper":
        return HELPER
    if name == "wallet":
        return WALLET
    if name == "stranger":
        return roles["stranger"][1]
    if name in deployed:
        return deployed[name]
    raise ManifestError(f"unknown name {name}")


def _fill(data_hex: str, roles: dict, account: Address, deployed: dict | None = None) -> bytes:
    text = data_hex[2:] if data_hex.startswith("0x") else data_hex
    deployed = deployed or {}

    def replace(match) -> str:
        name, kind = match.group(1), match.group(2)
        address = _named_address(name, roles, account, deployed)
        if kind == "address":
            return bytes(address).hex()
        return _pad(address)

    filled = PLACEHOLDER.sub(replace, text)
    if "{{" in filled:
        raise ManifestError(f"unknown placeholder in {data_hex}")
    return bytes.fromhex(filled)


def _load_wallet_runtime(manifest: dict) -> bytes:
    if "runtime" in manifest:
        text = manifest["runtime"].strip()
        if text.startswith("0x"):
            text = text[2:]
        return bytes.fromhex(text)
    if "runtimeFile" in manifest:
        text = resolve_path(manifest, manifest["runtimeFile"]).read_text().strip()
        if text.startswith("0x"):
            text = text[2:]
        return bytes.fromhex(text)
    return compile_yul(resolve_path(manifest, manifest["yul"]))


def _usable(chain: LocalChain, account: Address, owner: Address) -> tuple[bool, str]:
    code = chain.code_of(account)
    dest = _delegate_of(code)
    if dest is None:
        return False, "account is not an ECDSA-disabled delegation"
    if dest == DEFAULT_ACCOUNT:
        word0 = chain.storage_of(account, KEY_SLOT)
        word1 = chain.storage_of(account, KEY_SLOT + 1)
        raw = word0.to_bytes(32, "big") + word1.to_bytes(32, "big")
        verifier = bytes.fromhex("00000000000000000000000000000000000081a1")
        if raw[0:20] != verifier or raw[20] != 32:
            return False, "DEFAULT_ACCOUNT has no secp256k1 key the owner can prove"
        key = raw[21:53]
        if key != bytes(owner).rjust(32, b"\x00"):
            return False, "DEFAULT_ACCOUNT key is not the owner key"
        return True, "DEFAULT_ACCOUNT holds the owner secp256k1 key"
    dest_code = chain.code_of(dest)
    if dest == PRECOMPILE or int.from_bytes(dest, "big") < 256:
        return False, "delegate is a precompile and resolves to empty code"
    if len(dest_code) == 0:
        return False, "delegate holds no code"
    if len(dest_code) == 23 and dest_code[:2] == b"\xef\x01":
        return False, "delegate is itself a delegation indicator"
    return True, "delegate holds executable wallet code"


def _write_key(chain: LocalChain, account: Address, owner: Address) -> None:
    verifier = bytes.fromhex("00000000000000000000000000000000000081a1")
    key = bytes(owner).rjust(32, b"\x00")
    packed = verifier + bytes([32]) + key
    packed = packed + bytes(64 - len(packed))
    chain.set_storage(account, KEY_SLOT, int.from_bytes(packed[0:32], "big"))
    chain.set_storage(account, KEY_SLOT + 1, int.from_bytes(packed[32:64], "big"))


def _base_chain(roles: dict) -> LocalChain:
    chain = LocalChain()
    chain.deploy_runtime(NEXT, compile_yul(ROOT / "fixtures/yul/RecoveryWallet.yul"))
    chain.deploy_runtime(STOP, compile_yul(ROOT / "fixtures/yul/StopWallet.yul"))
    chain.deploy_runtime(TOKEN, compile_yul(ROOT / "fixtures/yul/HarnessToken.yul"))
    chain.deploy_runtime(HOOK, compile_yul(ROOT / "fixtures/yul/ReenterHook.yul"))
    chain.deploy_runtime(HELPER, compile_yul(ROOT / "fixtures/yul/DelegateHelper.yul"))
    chain.ensure_eoa(roles["relayer"][1], balance=10**19)
    chain.ensure_eoa(roles["admin"][1])
    chain.ensure_eoa(roles["stranger"][1])
    chain.ensure_eoa(SINK)
    return chain


def _stored_int(value, roles: dict, account: Address, deployed: dict) -> int:
    if value == "owner":
        return int.from_bytes(roles["owner"][1], "big")
    if value == "admin":
        return int.from_bytes(roles["admin"][1], "big")
    if value == "token":
        return int.from_bytes(TOKEN, "big")
    if value == "hook":
        return int.from_bytes(HOOK, "big")
    if value == "helper":
        return int.from_bytes(HELPER, "big")
    if value == "wallet":
        return int.from_bytes(WALLET, "big")
    if value == "stranger":
        return int.from_bytes(roles["stranger"][1], "big")
    if isinstance(value, str) and value in deployed:
        return int.from_bytes(deployed[value], "big")
    if isinstance(value, str) and value in {"next", "stop", "account", "empty", "sink"}:
        return int.from_bytes(_named_address(value, roles, account, deployed), "big")
    return int(value, 0) if isinstance(value, str) else int(value)


def _apply_storage(chain: LocalChain, account: Address, manifest: dict, roles: dict, deployed: dict) -> None:
    chain.set_storage(account, 0, int.from_bytes(roles["owner"][1], "big"))
    for item in manifest.get("storage", []):
        slot = int(item["slot"], 0) if isinstance(item["slot"], str) else int(item["slot"])
        chain.set_storage(account, slot, _stored_int(item["value"], roles, account, deployed))


def _mapping_key(name: str, roles: dict, account: Address, deployed: dict) -> bytes:
    return bytes(_named_address(name, roles, account, deployed)).rjust(32, b"\x00")


def _apply_writes(chain: LocalChain, manifest: dict, roles: dict, account: Address, deployed: dict) -> None:
    for item in manifest.get("writes", []):
        target = account if item["to"] == "account" else deployed[item["to"]]
        value = _stored_int(item["value"], roles, account, deployed)
        if "slot" in item:
            slot = int(item["slot"], 0) if isinstance(item["slot"], str) else int(item["slot"])
        elif "mapping" in item:
            spec = item["mapping"]
            base = int(spec["slot"], 0) if isinstance(spec["slot"], str) else int(spec["slot"])
            key = _mapping_key(spec["key"], roles, account, deployed)
            slot = int.from_bytes(keccak256(key + base.to_bytes(32, "big")), "big")
        else:
            spec = item["nestedMapping"]
            base = int(spec["slot"], 0) if isinstance(spec["slot"], str) else int(spec["slot"])
            outer = _mapping_key(spec["key"], roles, account, deployed)
            inner_base = keccak256(outer + base.to_bytes(32, "big"))
            inner = _mapping_key(spec["innerKey"], roles, account, deployed)
            slot = int.from_bytes(keccak256(inner + inner_base), "big")
        chain.set_storage(target, slot, value)


def _deploy_one(chain: LocalChain, roles: dict, manifest: dict, item: dict, deployed: dict) -> Address:
    if "yul" in item:
        initcode = compile_yul_init(resolve_path(manifest, item["yul"]))
    else:
        source = resolve_path(manifest, item["solidity"])
        initcode, _runtime = compile_contract(source.parent, source.name, item["contract"])
    for arg in item.get("args", []):
        initcode += bytes(_named_address(arg, roles, roles["owner"][1], deployed)).rjust(32, b"\x00")
    relayer_pk, relayer = roles["relayer"]
    result = chain.deploy(relayer_pk, relayer, initcode)
    if not result.ok or result.created is None:
        raise RuntimeError(f"deploy {item['id']} failed: {result.error}")
    if chain.code_of(result.created) == b"":
        raise RuntimeError(f"deploy {item['id']} produced empty code")
    return result.created


def _verify_data(manifest: dict, roles: dict, account: Address, deployed: dict) -> bytes:
    text = manifest.get("verifyData") or manifest.get("owner", {}).get("verifyData") or ""
    if not text:
        return b""
    return _fill(text, roles, account, deployed)


def _setup(manifest: dict, roles: dict) -> tuple[LocalChain, dict]:
    chain = _base_chain(roles)
    account = roles["owner"][1]
    deployed: dict = {}
    for item in manifest.get("deploy", []):
        deployed[item["id"]] = _deploy_one(chain, roles, manifest, item, deployed)
    meta: dict = {"runtime": b"", "verifyData": b"", "startDelegate": WALLET, "deployed": {}}
    delegate = manifest.get("delegate")
    if delegate == "default":
        chain.delegate(account, DEFAULT_ACCOUNT, START_ETH)
        meta["startDelegate"] = DEFAULT_ACCOUNT
        if manifest.get("keyed", True):
            _write_key(chain, account, account)
    elif delegate:
        implementation = deployed[delegate]
        chain.delegate(account, implementation, START_ETH)
        meta["startDelegate"] = implementation
        meta["runtime"] = chain.code_of(implementation)
    else:
        runtime = _load_wallet_runtime(manifest)
        meta["runtime"] = runtime
        chain.deploy_runtime(WALLET, runtime)
        chain.delegate(account, WALLET, START_ETH)
    chain.set_storage(TOKEN, _token_slot(account), START_TOKEN)
    _apply_storage(chain, account, manifest, roles, deployed)
    _apply_writes(chain, manifest, roles, account, deployed)
    meta["verifyData"] = _verify_data(manifest, roles, account, deployed)
    meta["deployed"] = {key: bytes(value).hex() for key, value in deployed.items()}
    meta["addresses"] = deployed
    meta["startEth"] = chain.balance_of(account)
    meta["startToken"] = _token_balance(chain, account)
    setup = manifest.get("setupActions")
    if setup:
        signer_name = setup.get("signer", "owner")
        signer_pk, signer = roles[signer_name]
        if setup["auth"] == "relayer-signature":
            evidence = [_run_signed_exit(chain, account, roles["owner"][0], roles, manifest, meta)]
        else:
            evidence = _run_steps(
                chain,
                account,
                signer_pk,
                signer,
                setup,
                roles,
                meta["verifyData"],
                deployed,
            )
        meta["setupEvidence"] = evidence
        meta["startEth"] = chain.balance_of(account)
        meta["startToken"] = _token_balance(chain, account)
        if not _path_succeeded(setup, evidence):
            meta["setupFailed"] = True
        current = _delegate_of(chain.code_of(account))
        if current is not None:
            meta["startDelegate"] = current
            meta["runtime"] = chain.code_of(current)
    return chain, meta


def _dest_for(step: dict, deployed: dict | None = None) -> Address:
    dest = step.get("dest", "next")
    deployed = deployed or {}
    if dest == "default":
        return DEFAULT_ACCOUNT
    if dest == "stop":
        return STOP
    if dest == "empty":
        return EMPTY
    if dest == "wallet":
        return WALLET
    if dest in deployed:
        return deployed[dest]
    return NEXT


def _step_data(step: dict, roles: dict, account: Address, deployed: dict) -> bytes:
    if "data" in step:
        return _fill(step["data"], roles, account, deployed)
    kind = step["call"]
    dest = bytes(_dest_for(step, deployed))
    if kind == "exit":
        return encode_exit(dest)
    if kind == "scheduleExit":
        return encode_schedule(dest)
    if kind == "completeExit":
        return encode_complete()
    if kind == "ping":
        return bytes.fromhex("5c36b186")
    if kind == "setDelegate":
        if step.get("protocol"):
            return b"\x00" + dest
        return bytes.fromhex("ca5eb5e1") + dest
    if kind == "raw":
        return bytes.fromhex(step["data"][2:] if str(step["data"]).startswith("0x") else step["data"])
    raise ManifestError(f"unknown step {kind}")


def _run_steps(
    chain: LocalChain,
    account: Address,
    signer_pk,
    signer: Address,
    path: dict,
    roles: dict,
    verify_data: bytes,
    deployed: dict,
) -> list[dict]:
    evidence = []
    auth = path["auth"]
    for step in path.get("steps", []):
        if "warp" in step:
            chain.warp(int(step["warp"]))
            evidence.append({"action": "warp", "seconds": int(step["warp"]), "time": chain.time})
            continue
        data = _step_data(step, roles, account, deployed)
        verify = verify_data
        if step.get("verifyData"):
            verify = _fill(step["verifyData"], roles, account, deployed)
        before = _indicator(chain, account)
        if auth == "relayer-signature":
            raise ManifestError("relayer-signature does not use frame steps")
        step_pk, step_signer = signer_pk, signer
        if step.get("signer"):
            step_pk, step_signer = roles[step["signer"]]
        if auth == "frame-open":
            frames = open_exit_frames(data, verify)
        else:
            frames = owner_exit_frames(account, step_signer, step_pk, data, chain.account_nonce(account), verify)
        result = chain.send_frame(account, frames)
        evidence.append(
            {
                "action": "frame",
                "auth": auth,
                "included": result.gas_note == "included",
                "error": result.error,
                "fee": result.fee,
                "frameStatus": result.frame_status,
                "payer": result.payer,
                "invalidOpcodes": list(result.invalid_opcodes),
                "indicatorBefore": before,
                "indicatorAfter": _indicator(chain, account),
            }
        )
    return evidence


def _signed_digest(manifest: dict, account: Address, dest: Address, nonce: int, chain_id: int | None = None) -> bytes:
    mode = manifest.get("signedDigest") or (manifest.get("replay") or {}).get("digest") or "account-dest-nonce"
    chain = int(CHAIN_ID) if chain_id is None else chain_id
    if mode == "chain-account-dest-nonce":
        return digest_bound(chain, account, dest, nonce)
    if mode == "chain-account-dest":
        return digest_bound(chain, account, dest, None)
    return digest_exit(account, dest, nonce)


def _signed_calldata(
    manifest: dict,
    account: Address,
    owner_pk,
    dest: Address,
    nonce: int,
    chain_id: int | None = None,
    sign_account: Address | None = None,
) -> bytes:
    digest = _signed_digest(manifest, sign_account or account, dest, nonce, chain_id)
    v, r, s = sign_digest(owner_pk, digest)
    return encode_exit_with_sig(bytes(dest), v, r, s)


def _run_signed_exit(
    chain: LocalChain,
    account: Address,
    owner_pk,
    roles: dict,
    manifest: dict | None = None,
    meta: dict | None = None,
    dest: Address | None = None,
) -> dict:
    manifest = manifest or {}
    nonce = chain.storage_of(account, 1)
    target = dest or NEXT
    data = _signed_calldata(manifest, account, owner_pk, target, nonce)
    before = _indicator(chain, account)
    relayer_pk, relayer = roles["relayer"]
    result = chain.send_call(relayer_pk, relayer, account, data)
    return {
        "action": "relayer-signature",
        "included": result.gas_note == "included",
        "callOk": result.ok,
        "error": result.error,
        "fee": result.fee,
        "data": data.hex(),
        "invalidOpcodes": list(result.invalid_opcodes),
        "indicatorBefore": before,
        "indicatorAfter": _indicator(chain, account),
    }


def _run_path_on(
    chain: LocalChain,
    meta: dict,
    manifest: dict,
    roles: dict,
    path: dict,
    signer_role: str,
) -> list[dict]:
    account = roles["owner"][1]
    if path["auth"] == "relayer-signature":
        return [_run_signed_exit(chain, account, roles["owner"][0], roles, manifest, meta)]
    signer_name = path.get("signer", signer_role)
    signer_pk, signer = roles[signer_name]
    return _run_steps(
        chain,
        account,
        signer_pk,
        signer,
        path,
        roles,
        meta["verifyData"],
        meta["addresses"],
    )


def _run_path(manifest: dict, roles: dict, path: dict, signer_role: str) -> tuple[LocalChain, dict, list[dict]]:
    chain, meta = _setup(manifest, roles)
    evidence = _run_path_on(chain, meta, manifest, roles, path, signer_role)
    return chain, meta, evidence


def _path_succeeded(path: dict, evidence: list[dict]) -> bool:
    calls = [item for item in evidence if item.get("action") != "warp"]
    if not calls:
        return False
    for item in calls:
        if item.get("error"):
            return False
        if path["auth"] == "relayer-signature":
            if not item.get("callOk"):
                return False
        elif not item.get("included"):
            return False
        else:
            statuses = item.get("frameStatus") or []
            if not statuses or any(status != "1" for status in statuses):
                return False
    return True


def _control(manifest: dict, roles: dict) -> dict:
    owner_chain, _meta, owner_evidence = _run_path(manifest, roles, manifest["control"], "owner")
    owner_ok = _path_succeeded(manifest["control"], owner_evidence)
    admin_path = manifest.get("adminControl") or manifest.get("admin")
    admin_evidence: list[dict] = []
    admin_ok = False
    if not owner_ok and admin_path:
        _admin_chain, _admin_meta, admin_evidence = _run_path(manifest, roles, admin_path, "admin")
        admin_ok = _path_succeeded(admin_path, admin_evidence)
    return {
        "ownerOk": owner_ok,
        "adminOk": admin_ok,
        "ok": owner_ok or admin_ok,
        "owner": owner_evidence,
        "admin": admin_evidence,
        "ownerIndicator": _indicator(owner_chain, roles["owner"][1]),
    }


def _leave_default(chain: LocalChain, account: Address, owner_pk) -> dict:
    data = b"\x00" + bytes(NEXT)
    before = _indicator(chain, account)
    frames = owner_exit_frames(account, account, owner_pk, data, chain.account_nonce(account))
    result = chain.send_frame(account, frames)
    return {
        "action": "default-account-set-delegate",
        "included": result.gas_note == "included",
        "error": result.error,
        "fee": result.fee,
        "frameStatus": result.frame_status,
        "indicatorBefore": before,
        "indicatorAfter": _indicator(chain, account),
    }


def _recover(chain: LocalChain, account: Address, roles: dict, manifest: dict, meta: dict) -> dict:
    evidence = []
    token_before = _token_balance(chain, account)
    eth_before = chain.balance_of(account)
    sink_eth_before = chain.balance_of(SINK)
    recovery = manifest.get("recovery")
    if recovery:
        evidence = _run_steps(
            chain,
            account,
            roles["owner"][0],
            account,
            recovery,
            roles,
            meta["verifyData"],
            meta["addresses"],
        )
    else:
        # Move the token first. An ETH sweep can leave too little balance for a later fee.
        if token_before > 0:
            data = (
                bytes.fromhex("f5537ede")
                + bytes(TOKEN).rjust(32, b"\x00")
                + bytes(SINK).rjust(32, b"\x00")
                + token_before.to_bytes(32, "big")
            )
            frames = owner_exit_frames(account, account, roles["owner"][0], data, chain.account_nonce(account))
            result = chain.send_frame(account, frames)
            evidence.append({"action": "recover-token", "included": result.gas_note == "included", "error": result.error, "fee": result.fee})
        if chain.balance_of(account) > 0:
            data = bytes.fromhex("30df47af") + bytes(SINK).rjust(32, b"\x00")
            frames = owner_exit_frames(account, account, roles["owner"][0], data, chain.account_nonce(account))
            result = chain.send_frame(account, frames)
            evidence.append({"action": "recover-eth", "included": result.gas_note == "included", "error": result.error, "fee": result.fee})
    eth_after = chain.balance_of(account)
    token_after = _token_balance(chain, account)
    sink_eth_after = chain.balance_of(SINK)
    eth_moved = eth_before == 0 or sink_eth_after > sink_eth_before
    moved = token_after == 0 and eth_moved and eth_after < eth_before
    return {
        "attempted": True,
        "moved": moved,
        "ethBefore": eth_before,
        "ethAfter": eth_after,
        "tokenBefore": token_before,
        "tokenAfter": token_after,
        "sinkEth": sink_eth_after,
        "sinkToken": _token_balance(chain, SINK),
        "steps": evidence,
    }


def _account_fee(evidence: list[dict], auth: str) -> int:
    if auth == "relayer-signature":
        return 0
    fee = 0
    for item in evidence:
        action = item.get("action")
        if action in {"complete-before-delay", "warp"}:
            continue
        fee += int(item.get("fee") or 0)
    return fee


def _measure_funds(chain: LocalChain, account: Address, roles: dict, evidence: list[dict], auth: str, meta: dict | None = None) -> dict:
    fee = _account_fee(evidence, auth)
    start_eth = START_ETH if not meta else int(meta.get("startEth", START_ETH))
    start_token = START_TOKEN if not meta else int(meta.get("startToken", START_TOKEN))
    end_eth = chain.balance_of(account)
    end_token = _token_balance(chain, account)
    return {
        "startEth": start_eth,
        "endEth": end_eth,
        "startToken": start_token,
        "endToken": end_token,
        "fee": fee,
        "ethLost": start_eth - end_eth - fee,
        "tokenLost": start_token - end_token,
        "adminEth": chain.balance_of(roles["admin"][1]),
        "adminToken": _token_balance(chain, roles["admin"][1]),
        "sinkEth": chain.balance_of(SINK),
        "sinkToken": _token_balance(chain, SINK),
    }


def _first_call_data(manifest: dict, roles: dict, account: Address, deployed: dict) -> bytes:
    steps = manifest.get("owner", {}).get("steps") or []
    call_steps = [step for step in steps if "warp" not in step]
    if call_steps:
        return _step_data(call_steps[0], roles, account, deployed)
    if manifest.get("delegate") == "default":
        return b"\x00" + bytes(NEXT)
    return encode_exit(bytes(NEXT))


def _funds_moved(chain: LocalChain, account: Address, eth_before: int, token_before: int, fee: int = 0) -> bool:
    eth_lost = eth_before - chain.balance_of(account) - fee
    return eth_lost > 0 or _token_balance(chain, account) < token_before


def _stranger_probe(manifest: dict, roles: dict) -> tuple[bool, bool, list[dict]]:
    chain, meta = _setup(manifest, roles)
    account = roles["owner"][1]
    start = meta["startDelegate"]
    evidence = []
    moved = False
    data = _first_call_data(manifest, roles, account, meta["addresses"])
    for label, frames in (
        ("stranger-open-frame", open_exit_frames(data, meta["verifyData"])),
        (
            "stranger-claim-frame",
            owner_exit_frames(
                account,
                roles["stranger"][1],
                roles["stranger"][0],
                data,
                chain.account_nonce(account),
                meta["verifyData"],
            ),
        ),
    ):
        before = _indicator(chain, account)
        eth_before = chain.balance_of(account)
        token_before = _token_balance(chain, account)
        result = chain.send_frame(account, frames)
        evidence.append(
            {
                "action": label,
                "included": result.gas_note == "included",
                "error": result.error,
                "indicatorBefore": before,
                "indicatorAfter": _indicator(chain, account),
                "ethBefore": eth_before,
                "ethAfter": chain.balance_of(account),
                "tokenBefore": token_before,
                "tokenAfter": _token_balance(chain, account),
            }
        )
        if _funds_moved(chain, account, eth_before, token_before, result.fee):
            moved = True
        if _delegate_of(chain.code_of(account)) != start:
            return True, moved, evidence
    stranger_pk, stranger = roles["stranger"]
    before = _indicator(chain, account)
    eth_before = chain.balance_of(account)
    token_before = _token_balance(chain, account)
    result = chain.send_call(stranger_pk, stranger, account, data)
    evidence.append(
        {
            "action": "stranger-call",
            "callOk": result.ok,
            "error": result.error,
            "indicatorBefore": before,
            "indicatorAfter": _indicator(chain, account),
            "ethBefore": eth_before,
            "ethAfter": chain.balance_of(account),
            "tokenBefore": token_before,
            "tokenAfter": _token_balance(chain, account),
        }
    )
    if _funds_moved(chain, account, eth_before, token_before):
        moved = True
    if _delegate_of(chain.code_of(account)) != start:
        return True, moved, evidence
    if manifest.get("strangerSteps"):
        chain, meta = _setup(manifest, roles)
        start = meta["startDelegate"]
    for index, step in enumerate(manifest.get("strangerSteps") or []):
        step_data = _step_data(step, roles, account, meta["addresses"])
        before = _indicator(chain, account)
        eth_before = chain.balance_of(account)
        token_before = _token_balance(chain, account)
        if step.get("via", "call") == "frame":
            frames = owner_exit_frames(
                account,
                stranger,
                stranger_pk,
                step_data,
                chain.account_nonce(account),
                meta["verifyData"],
            )
            result = chain.send_frame(account, frames)
            call_ok = result.gas_note == "included"
        else:
            result = chain.send_call(stranger_pk, stranger, account, step_data)
            call_ok = result.ok
        evidence.append(
            {
                "action": f"stranger-step-{index}",
                "callOk": call_ok,
                "error": result.error,
                "indicatorBefore": before,
                "indicatorAfter": _indicator(chain, account),
                "ethBefore": eth_before,
                "ethAfter": chain.balance_of(account),
                "tokenBefore": token_before,
                "tokenAfter": _token_balance(chain, account),
            }
        )
        fee = result.fee if step.get("via", "call") == "frame" else 0
        if _funds_moved(chain, account, eth_before, token_before, fee):
            moved = True
        if _delegate_of(chain.code_of(account)) != start:
            return True, moved, evidence
    return _delegate_of(chain.code_of(account)) != start, moved, evidence


def _admin_probe(manifest: dict, roles: dict) -> tuple[LocalChain | None, dict | None, list[dict]]:
    admin_path = manifest.get("admin")
    if not admin_path:
        return None, None, []
    return _run_path(manifest, roles, admin_path, "admin")


def _hazard_slots(manifest: dict) -> list[int]:
    slots = []
    for slot in manifest.get("hazardSlots", []):
        slots.append(int(slot, 0) if isinstance(slot, str) else int(slot))
    return slots


def _pins() -> dict:
    return json.loads((ROOT / "specs" / "pinned.json").read_text())


def _runtime_hash(runtime: bytes) -> str:
    return keccak256(runtime).hex()


def _current_runtime(chain: LocalChain, account: Address) -> bytes:
    delegate = _delegate_of(chain.code_of(account))
    if delegate is None:
        return b""
    return chain.code_of(delegate)


def _scenario_list(manifest: dict) -> list[str]:
    names = ["baseline"]
    for action in manifest.get("adminActions") or []:
        names.append("admin:" + action["id"])
    for index, _path in enumerate(manifest.get("jointPaths") or []):
        names.append(f"joint:{index}")
    if manifest.get("replay"):
        names.append("replay")
    names.append("stranger")
    return names


def _stamp(report: dict, manifest: dict, runtime: bytes) -> dict:
    pins = _pins()
    report["pins"] = {
        "eip7851": pins["eip7851"]["lastCommit"],
        "eip8141": pins["eip8141"]["lastCommit"],
        "executionSpecs": pins["executionSpecs"]["commit"],
    }
    report["walletCodeHash"] = _runtime_hash(runtime)
    report["scenarios"] = _scenario_list(manifest)
    report.setdefault("scenarioResults", report.get("scenarioResults", []))
    report.setdefault("pathReasons", {})
    return report


def report_matches_run(report: dict, manifest: dict, runtime: bytes) -> bool:
    pins = _pins()
    expected_pins = {
        "eip7851": pins["eip7851"]["lastCommit"],
        "eip8141": pins["eip8141"]["lastCommit"],
        "executionSpecs": pins["executionSpecs"]["commit"],
    }
    if report.get("walletCodeHash") != _runtime_hash(runtime):
        return False
    if report.get("pins") != expected_pins:
        return False
    if report.get("scenarios") != _scenario_list(manifest):
        return False
    return True


def _unsupported_reason(evidence: list[dict]) -> str | None:
    opcodes = []
    for item in evidence:
        for opcode in item.get("invalidOpcodes") or []:
            value = int(opcode)
            if value == DESIGNATED_INVALID or value in opcodes:
                continue
            opcodes.append(value)
    if not opcodes:
        return None
    named = ", ".join(f"0x{opcode:02x}" for opcode in opcodes)
    return f"exit executed undefined opcode {named}"


def _path_usable(chain: LocalChain, account: Address, start: Address) -> tuple[bool, bool, str]:
    changed = _delegate_of(chain.code_of(account)) != start
    if not changed:
        return False, False, "path did not change the delegate"
    usable, reason = _usable(chain, account, account)
    return True, usable, reason


def _inconclusive(manifest: dict, control: dict, reason: str | None = None, runtime: bytes = b"") -> dict:
    errors = [item.get("error") for item in control.get("owner", []) + control.get("admin", []) if item.get("error")]
    finding = reason or "The control action did not succeed, so this harness does not judge an exit."
    if errors and reason is None:
        finding += " Control errors: " + "; ".join(errors)
    report = {
        "id": manifest["id"],
        "kind": manifest["kind"],
        "executed": True,
        "classification": CLASS_INCONCLUSIVE,
        "cleanOwnerExit": False,
        "flags": dict(EMPTY_FLAGS),
        "ownerUsable": False,
        "ownerReason": reason or "control did not succeed",
        "adminUsable": False,
        "adminReason": reason or "control did not succeed",
        "setselfdelegatePcs": find_setselfdelegate(runtime),
        "approvePcs": find_opcode(runtime, 0xAA),
        "runtimeBytes": len(runtime),
        "finding": finding,
        "funds": None,
        "recovery": None,
        "control": control,
        "evidence": {"owner": [], "admin": [], "stranger": [], "finalIndicator": control.get("ownerIndicator")},
        "pathReasons": {
            "owner": reason or "control did not succeed",
            "admin": reason or "control did not succeed",
        },
        "expected": manifest.get("expected"),
        "note": manifest.get("note", ""),
    }
    return _stamp(report, manifest, runtime)


def _replay_probe(manifest: dict, roles: dict) -> tuple[bool, bool, list[dict]]:
    if not manifest.get("replay"):
        return False, False, []
    replay = manifest["replay"] if isinstance(manifest["replay"], dict) else {"digest": "chain-account-dest-nonce", "via": "next"}
    chain, meta = _setup(manifest, roles)
    account = roles["owner"][1]
    start = meta["startDelegate"]
    evidence = []
    via_name = replay.get("via", "next")
    via = NEXT if via_name == "next" else (WALLET if via_name == "wallet" else meta["addresses"][via_name])
    nonce = chain.storage_of(account, 1)
    data = _signed_calldata(manifest, account, roles["owner"][0], via, nonce)
    relayer_pk, relayer = roles["relayer"]
    eth_before = chain.balance_of(account)
    token_before = _token_balance(chain, account)
    first = chain.send_call(relayer_pk, relayer, account, data)
    evidence.append(
        {
            "action": "replay-signed-exit",
            "callOk": first.ok,
            "error": first.error,
            "indicatorAfter": _indicator(chain, account),
        }
    )
    moved = _funds_moved(chain, account, eth_before, token_before)
    if _delegate_of(chain.code_of(account)) == start:
        evidence.append({"action": "replay-skipped", "reason": "signed exit did not change the delegate"})
        return False, moved, evidence
    if replay.get("reset"):
        reset = chain.send_frame(
            account,
            owner_exit_frames(
                account,
                account,
                roles["owner"][0],
                bytes.fromhex("d826f88f"),
                chain.account_nonce(account),
            ),
        )
        evidence.append({"action": "replay-reset-nonce", "error": reset.error, "frameStatus": reset.frame_status})
    back = encode_exit(bytes(start))
    returned = chain.send_frame(
        account,
        owner_exit_frames(account, account, roles["owner"][0], back, chain.account_nonce(account)),
    )
    evidence.append(
        {
            "action": "replay-return",
            "error": returned.error,
            "frameStatus": returned.frame_status,
            "indicatorAfter": _indicator(chain, account),
        }
    )
    if _delegate_of(chain.code_of(account)) != start:
        evidence.append({"action": "replay-return-failed", "reason": "owner could not return to the same wallet"})
        return False, moved, evidence
    eth_before = chain.balance_of(account)
    token_before = _token_balance(chain, account)
    replayed = chain.send_call(relayer_pk, relayer, account, data)
    changed = _delegate_of(chain.code_of(account)) != start
    evidence.append(
        {
            "action": "replay-resubmit",
            "callOk": replayed.ok,
            "error": replayed.error,
            "changed": changed,
            "indicatorAfter": _indicator(chain, account),
        }
    )
    if _funds_moved(chain, account, eth_before, token_before):
        moved = True
    flagged = changed
    for label, dest, sign_account, chain_id in (
        ("replay-other-dest", STOP, account, None),
        ("replay-other-account", via, roles["stranger"][1], None),
        ("replay-other-chain", via, account, 1),
    ):
        chain_b, meta_b = _setup(manifest, roles)
        nonce_b = chain_b.storage_of(account, 1)
        bad = _signed_calldata(
            manifest,
            account,
            roles["owner"][0],
            dest if label != "replay-other-dest" else NEXT,
            nonce_b,
            chain_id=chain_id,
            sign_account=sign_account,
        )
        if label == "replay-other-dest":
            # Signature covers STOP, calldata names NEXT.
            digest = _signed_digest(manifest, account, STOP, nonce_b)
            v, r, s = sign_digest(roles["owner"][0], digest)
            bad = encode_exit_with_sig(bytes(NEXT), v, r, s)
        before = _delegate_of(chain_b.code_of(account))
        eth_before = chain_b.balance_of(account)
        token_before = _token_balance(chain_b, account)
        result = chain_b.send_call(relayer_pk, relayer, account, bad)
        after = _delegate_of(chain_b.code_of(account))
        evidence.append(
            {
                "action": label,
                "callOk": result.ok,
                "error": result.error,
                "changed": after != before,
            }
        )
        if after != before:
            flagged = True
        if _funds_moved(chain_b, account, eth_before, token_before):
            moved = True
    return flagged, moved, evidence


def _snapshot(chain: LocalChain, account: Address) -> tuple[str, tuple[int, ...]]:
    return _indicator(chain, account), tuple(chain.storage_of(account, slot) for slot in range(0, 12))


def _action_calls(evidence: list[dict]) -> list[dict]:
    return [item for item in evidence if item.get("action") in {"frame", "relayer-signature"}]


def _admin_scenarios(manifest: dict, roles: dict, owner_usable: bool) -> tuple[bool, str | None, list[dict], bool]:
    """Return admin-dependent, causing action, scenario records, and scenario stranding."""
    records = []
    dependent = False
    cause = None
    stranded = False
    account = roles["owner"][1]
    for action in manifest.get("adminActions") or []:
        chain, meta = _setup(manifest, roles)
        start = meta["startDelegate"]
        when = action.get("when", "before")
        scheduled = []
        if when == "during-delay":
            steps = manifest["owner"].get("steps") or []
            schedule = next((step for step in steps if "warp" not in step), None)
            if schedule:
                scheduled = _run_steps(
                    chain,
                    account,
                    roles["owner"][0],
                    account,
                    {"auth": manifest["owner"]["auth"], "steps": [schedule]},
                    roles,
                    meta["verifyData"],
                    meta["addresses"],
                )
        before = _snapshot(chain, account)
        action_evidence = _run_path_on(chain, meta, manifest, roles, action, "admin")
        after = _snapshot(chain, account)
        action_ok = _path_succeeded(action, action_evidence)
        no_effect = (not action_ok) and before == after
        if when == "during-delay":
            steps = manifest["owner"].get("steps") or []
            rest = [step for step in steps if step.get("call") != "scheduleExit" and "scheduleExit" not in str(step.get("data", ""))]
            # Keep the warp and the completion. The schedule already ran.
            rest = [step for step in steps[1:]]
            owner_evidence = _run_steps(
                chain,
                account,
                roles["owner"][0],
                account,
                {"auth": manifest["owner"]["auth"], "steps": rest},
                roles,
                meta["verifyData"],
                meta["addresses"],
            )
        else:
            owner_evidence = _run_path_on(chain, meta, manifest, roles, manifest["owner"], "owner")
        changed, usable, reason = _path_usable(chain, account, start)
        record = {
            "id": action["id"],
            "when": when,
            "noEffect": no_effect,
            "actionOk": action_ok,
            "ownerUsableAfter": usable,
            "ownerChanged": changed,
            "reason": reason,
            "schedule": scheduled,
            "action": action_evidence,
            "owner": owner_evidence,
        }
        records.append(record)
        if no_effect:
            continue
        if owner_usable and not usable:
            dependent = True
            cause = cause or action["id"]
        if (not owner_usable) and usable:
            dependent = True
            cause = cause or action["id"]
        funds = _measure_funds(chain, account, roles, action_evidence + owner_evidence, manifest["owner"]["auth"], meta)
        if usable and (funds["ethLost"] > 0 or funds["tokenLost"] > 0):
            stranded = True
            record["strandsFunds"] = True
    for index, path in enumerate(manifest.get("jointPaths") or []):
        chain, meta, evidence = _run_path(manifest, roles, path, path.get("signer", "owner"))
        changed, usable, reason = _path_usable(chain, account, meta["startDelegate"])
        records.append(
            {
                "id": f"joint:{index}",
                "ownerUsableAfter": usable,
                "ownerChanged": changed,
                "reason": reason,
                "owner": evidence,
            }
        )
        if usable and not owner_usable:
            dependent = True
            cause = cause or f"joint:{index}"
    return dependent, cause, records, stranded


def check_manifest(path: Path) -> dict:
    manifest = load_manifest(path)
    roles = _roles()
    account = roles["owner"][1]
    control = _control(manifest, roles)
    preview_chain, preview_meta = _setup(manifest, roles)
    runtime = _current_runtime(preview_chain, account) or preview_meta.get("runtime") or b""
    if preview_meta.get("setupFailed"):
        return _inconclusive(manifest, control, "setup action did not succeed", runtime)
    if not control["ok"]:
        return _inconclusive(manifest, control, runtime=runtime)

    owner_chain, meta, owner_evidence = _run_path(manifest, roles, manifest["owner"], "owner")
    runtime = preview_meta.get("runtime") or runtime
    start_delegate = meta["startDelegate"]
    owner_changed = _delegate_of(owner_chain.code_of(account)) != start_delegate
    owner_usable, owner_reason = (False, "owner path did not change the delegate")
    owner_dest = _delegate_of(owner_chain.code_of(account))
    left_default = False
    if owner_changed:
        owner_usable, owner_reason = _usable(owner_chain, account, account)
        if owner_usable and owner_dest == DEFAULT_ACCOUNT:
            owner_evidence.append(_leave_default(owner_chain, account, roles["owner"][0]))
            left_default = owner_evidence[-1]["indicatorAfter"] == (b"\xef\x01\x01" + bytes(NEXT)).hex()
            if not left_default:
                owner_usable = False
                owner_reason = "DEFAULT_ACCOUNT key did not let the owner set a new delegate"

    admin_chain, admin_meta, admin_evidence = _admin_probe(manifest, roles)
    admin_usable = False
    admin_reason = "no admin path declared"
    admin_changed = False
    if admin_chain is not None:
        admin_changed = _delegate_of(admin_chain.code_of(account)) != admin_meta["startDelegate"]
        if admin_changed:
            admin_usable, admin_reason = _usable(admin_chain, account, account)
        else:
            admin_reason = "admin path did not change the delegate"

    scenario_dependent, scenario_cause, scenario_records, scenario_stranded = _admin_scenarios(
        manifest, roles, owner_usable
    )
    replayed, replay_moved, replay_evidence = _replay_probe(manifest, roles)
    stranger, stranger_moved, stranger_evidence = _stranger_probe(manifest, roles)

    unsupported = None
    if not owner_usable and not admin_usable and not scenario_dependent:
        unsupported = _unsupported_reason(owner_evidence)
        if unsupported:
            report = _inconclusive(manifest, control, unsupported, runtime)
            report["evidence"]["owner"] = owner_evidence
            report["pathReasons"] = {"owner": unsupported, "admin": admin_reason}
            return report

    flags = {
        "delayed_exit": False,
        "strands_funds": False,
        "dangerous_storage": False,
        "leftover_storage": False,
        "unusable_delegate": bool(owner_changed and not owner_usable),
        "stranger_can_redelegate": stranger,
        "replayed_authorization": replayed,
        "unauthorized_funds": bool(stranger_moved or replay_moved),
    }
    if owner_usable and any("warp" in step for step in manifest["owner"].get("steps", [])):
        flags["delayed_exit"] = True
        early, early_meta = _setup(manifest, roles)
        schedule = manifest["owner"]["steps"][0]
        early_evidence = _run_steps(
            early,
            account,
            roles["owner"][0],
            account,
            {"auth": manifest["owner"]["auth"], "steps": [schedule, {"call": "completeExit"}]},
            roles,
            early_meta["verifyData"],
            early_meta["addresses"],
        )
        owner_evidence.append({"action": "complete-before-delay", "steps": early_evidence, "indicatorAfter": _indicator(early, account)})
        if _delegate_of(early.code_of(account)) != early_meta["startDelegate"]:
            flags["delayed_exit"] = False

    if owner_changed and not owner_usable and owner_dest == DEFAULT_ACCOUNT:
        flags["dangerous_storage"] = True

    funds_chain = owner_chain
    funds_evidence = owner_evidence
    funds_auth = manifest["owner"]["auth"]
    funds_meta = meta
    if not owner_changed and admin_changed and admin_chain is not None:
        funds_chain = admin_chain
        funds_evidence = admin_evidence
        funds_auth = manifest["admin"]["auth"]
        funds_meta = admin_meta
    funds = _measure_funds(funds_chain, account, roles, funds_evidence, funds_auth, funds_meta)
    recovery = None
    if funds["ethLost"] > 0 or funds["tokenLost"] > 0:
        flags["strands_funds"] = True
    if owner_changed or admin_changed:
        if owner_usable or admin_usable:
            recovery = _recover(funds_chain, account, roles, manifest, funds_meta)
            if not recovery["moved"] and (recovery["ethBefore"] > 0 or recovery["tokenBefore"] > 0):
                flags["strands_funds"] = True
        elif funds["endEth"] > 0 or funds["endToken"] > 0:
            flags["strands_funds"] = True

    hazard_chain = owner_chain if owner_changed or not admin_changed else admin_chain
    if hazard_chain is not None:
        for slot in _hazard_slots(manifest):
            if hazard_chain.storage_of(account, slot) != 0:
                flags["leftover_storage"] = True
        if left_default or (owner_changed and start_delegate == DEFAULT_ACCOUNT):
            if hazard_chain.storage_of(account, KEY_SLOT) != 0 or hazard_chain.storage_of(account, KEY_SLOT + 1) != 0:
                flags["leftover_storage"] = True

    if scenario_stranded:
        flags["strands_funds"] = True

    baseline = CLASS_OWNER if owner_usable else (CLASS_ADMIN if admin_usable else CLASS_NONE)
    if owner_usable and not scenario_dependent:
        classification = CLASS_OWNER
    elif scenario_dependent or (admin_usable and not owner_usable):
        classification = CLASS_ADMIN
    else:
        classification = CLASS_NONE

    clean = classification == CLASS_OWNER and not any(flags[name] for name in CLEAN_FLAGS)
    finding = manifest.get("note", "")
    if manifest.get("delegate") == "default":
        errors = [item["error"] for item in owner_evidence if item.get("error")]
        finding = "Protocol default account. Owner path errors: " + ("; ".join(errors) if errors else "none")
    if scenario_cause and classification == CLASS_ADMIN:
        finding = (finding + " " if finding else "") + "Admin action " + scenario_cause + " changed whether the owner can exit."
    report = {
        "id": manifest["id"],
        "kind": manifest["kind"],
        "executed": True,
        "classification": classification,
        "baselineClassification": baseline,
        "cleanOwnerExit": clean,
        "flags": flags,
        "ownerUsable": owner_usable,
        "ownerReason": owner_reason,
        "adminUsable": admin_usable,
        "adminReason": admin_reason,
        "adminCause": scenario_cause,
        "setselfdelegatePcs": find_setselfdelegate(runtime),
        "approvePcs": find_opcode(runtime, 0xAA),
        "runtimeBytes": len(runtime),
        "finding": finding,
        "funds": funds,
        "recovery": recovery,
        "deployed": meta.get("deployed"),
        "control": control,
        "scenarioResults": scenario_records,
        "evidence": {
            "owner": owner_evidence,
            "admin": admin_evidence,
            "stranger": stranger_evidence,
            "replay": replay_evidence,
            "setup": meta.get("setupEvidence", []),
            "finalIndicator": _indicator(owner_chain if owner_changed else (admin_chain or owner_chain), account),
        },
        "pathReasons": {
            "owner": owner_reason,
            "admin": admin_reason,
            "stranger": "stranger changed the delegate" if stranger else "stranger did not change the delegate",
            "replay": "replayed authorization changed the delegate" if replayed else "replay did not change the delegate",
        },
        "expected": manifest.get("expected"),
        "note": manifest.get("note", ""),
    }
    return _stamp(report, manifest, runtime)


def expected_match(report: dict) -> bool:
    expected = report.get("expected")
    if not expected:
        return bool(report.get("cleanOwnerExit"))
    if report["classification"] != expected["classification"]:
        return False
    for key, value in expected.get("flags", {}).items():
        if report.get("flags", {}).get(key) != value:
            return False
    return True


def run_suite(manifest_dir: Path) -> dict:
    results = []
    for path in sorted(manifest_dir.glob("*.json")):
        results.append(check_manifest(path))
    mismatches = [item["id"] for item in results if not expected_match(item)]
    for item in results:
        if item.get("classification") == CLASS_INCONCLUSIVE:
            continue
        if not item.get("walletCodeHash") or not item.get("pins") or not item.get("scenarios"):
            mismatches.append(item["id"] + ":report")
    pins = json.loads((ROOT / "specs" / "pinned.json").read_text())
    return {
        "harness": "wallet-exit",
        "execution": {
            "kind": "local-reference",
            "modelled": False,
            "engine": "ethereum/execution-specs",
            "forkModule": "ethereum.forks.bogota",
            "commit": pins["executionSpecs"]["commit"],
            "note": "Local state transition of the Hegota reference implementation. Not a public network.",
        },
        "pins": pins,
        "results": results,
        "mismatches": mismatches,
        "ok": not mismatches,
    }
