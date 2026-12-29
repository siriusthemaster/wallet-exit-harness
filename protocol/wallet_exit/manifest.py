"""Load and validate a wallet-exit manifest."""

from __future__ import annotations

import json
import re
from pathlib import Path

AUTH = {"frame-claim", "frame-open", "relayer-signature"}
CALLS = {"exit", "scheduleExit", "completeExit", "setDelegate", "ping", "raw"}
SIGNERS = {"owner", "admin", "stranger", "relayer"}
PLACEHOLDER = re.compile(r"\{\{([A-Za-z0-9_-]+)(?::(address))?\}\}")
KNOWN_NAMES = {
    "next",
    "stop",
    "owner",
    "admin",
    "account",
    "token",
    "hook",
    "empty",
    "sink",
    "helper",
    "wallet",
    "stranger",
}


class ManifestError(ValueError):
    pass


def _hex_bytes(value: str, field: str) -> bytes:
    if not isinstance(value, str):
        raise ManifestError(f"{field} must be a hex string")
    text = value[2:] if value.startswith("0x") else value
    if len(text) % 2 or any(c not in "0123456789abcdefABCDEF" for c in text):
        raise ManifestError(f"{field} is not hex")
    return bytes.fromhex(text)


def _check_placeholders(text: str, field: str, extra: set[str]) -> None:
    if not isinstance(text, str):
        raise ManifestError(f"{field} must be a hex string")
    stripped = PLACEHOLDER.sub("", text)
    if "{{" in stripped or "}}" in stripped:
        raise ManifestError(f"{field} has an unknown placeholder")
    for name, _kind in PLACEHOLDER.findall(text):
        if name not in KNOWN_NAMES and name not in extra:
            raise ManifestError(f"{field} has an unknown placeholder")
    _hex_bytes(stripped, field)


def _check_steps(steps, field: str, extra: set[str], allow_empty: bool) -> None:
    if not isinstance(steps, list):
        raise ManifestError(f"{field} must be a list")
    if not steps and not allow_empty:
        raise ManifestError(f"{field} needs at least one step")
    for step in steps:
        if not isinstance(step, dict):
            raise ManifestError("each step must be an object")
        if "warp" in step:
            if not isinstance(step["warp"], int) or step["warp"] < 0:
                raise ManifestError("warp must be a non-negative integer")
            continue
        if "data" in step:
            _check_placeholders(step["data"], "step.data", extra)
        elif step.get("call") not in CALLS:
            raise ManifestError("step needs warp, data, or a known call")
        if step.get("call") == "raw" and "data" not in step:
            raise ManifestError("raw step needs data")
        dest = step.get("dest")
        if dest is not None and dest not in {"next", "stop", "empty", "default", "wallet"} and dest not in extra:
            raise ManifestError(f"unknown dest {dest}")
        if "verifyData" in step:
            _check_placeholders(step["verifyData"], "step.verifyData", extra)
        if "signer" in step and step["signer"] not in SIGNERS:
            raise ManifestError("step.signer must be owner, admin, stranger, or relayer")


def _check_path(path, field: str, extra: set[str], required: bool) -> None:
    if path is None:
        if required:
            raise ManifestError(f"{field} is required")
        return
    if not isinstance(path, dict) or path.get("auth") not in AUTH:
        raise ManifestError(f"{field}.auth must be frame-claim, frame-open, or relayer-signature")
    allow_empty = path.get("auth") == "relayer-signature"
    _check_steps(path.get("steps", []), f"{field}.steps", extra, allow_empty)
    if "verifyData" in path:
        _check_placeholders(path["verifyData"], f"{field}.verifyData", extra)
    if "signer" in path and path["signer"] not in SIGNERS:
        raise ManifestError(f"{field}.signer must be owner, admin, stranger, or relayer")
    if "dest" in path:
        raise ManifestError(f"{field} dest belongs on a step")


def load_manifest(path: Path) -> dict:
    try:
        raw = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise ManifestError(f"manifest is not JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ManifestError("manifest must be an object")
    if not isinstance(raw.get("id"), str) or not raw["id"]:
        raise ManifestError("id is required")
    if "kind" in raw and raw["kind"] not in {None, "wallet"}:
        raise ManifestError(f"unknown kind {raw['kind']}")
    raw["kind"] = "wallet"
    raw["_path"] = str(path)

    deploy = raw.get("deploy", [])
    if not isinstance(deploy, list):
        raise ManifestError("deploy must be a list")
    deploy_ids: set[str] = set()
    for item in deploy:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
            raise ManifestError("each deploy entry needs an id")
        if item["id"] in deploy_ids or item["id"] in KNOWN_NAMES:
            raise ManifestError(f"deploy id {item['id']} is reserved or repeated")
        sources = [key for key in ("yul", "solidity") if key in item]
        if len(sources) != 1:
            raise ManifestError("each deploy entry needs exactly one of yul or solidity")
        if "solidity" in item and not item.get("contract"):
            raise ManifestError("solidity deploy needs a contract name")
        args = item.get("args", [])
        if not isinstance(args, list) or any(not isinstance(arg, str) for arg in args):
            raise ManifestError("deploy args must be names")
        deploy_ids.add(item["id"])

    delegate = raw.get("delegate")
    if delegate is not None and delegate != "default" and delegate not in deploy_ids:
        raise ManifestError("delegate must be default or a deploy id")

    sources = [key for key in ("yul", "runtime", "runtimeFile") if key in raw]
    if delegate is None:
        if len(sources) != 1:
            raise ManifestError("wallet manifest needs exactly one of yul, runtime, runtimeFile")
        if "runtime" in raw:
            _hex_bytes(raw["runtime"], "runtime")
        if "runtimeFile" in raw:
            runtime_path = resolve_path(raw, raw["runtimeFile"])
            if not runtime_path.is_file():
                raise ManifestError(f"runtimeFile not found: {raw['runtimeFile']}")
            _hex_bytes(runtime_path.read_text().strip(), "runtimeFile")
    elif sources:
        raise ManifestError("a manifest with delegate must not also name wallet runtime")

    extra = set(deploy_ids)
    _check_path(raw.get("owner"), "owner", extra, True)
    _check_path(raw.get("control"), "control", extra, True)
    _check_path(raw.get("admin"), "admin", extra, False)
    _check_path(raw.get("adminControl"), "adminControl", extra, False)
    if raw.get("adminControl") is not None and raw.get("admin") is None:
        raise ManifestError("adminControl requires admin")
    if "verifyData" in raw:
        _check_placeholders(raw["verifyData"], "verifyData", extra)
    if "recovery" in raw:
        recovery = raw["recovery"]
        if not isinstance(recovery, dict):
            raise ManifestError("recovery must be an object")
        _check_path(recovery, "recovery", extra, True)

    for item in raw.get("storage", []):
        if not isinstance(item, dict) or "slot" not in item or "value" not in item:
            raise ManifestError("storage entries need slot and value")
    for item in raw.get("writes", []):
        if not isinstance(item, dict) or "to" not in item or "value" not in item:
            raise ManifestError("writes need to and value")
        if item["to"] not in deploy_ids and item["to"] not in {"account"}:
            raise ManifestError("write target must be account or a deploy id")
        schemes = [key for key in ("slot", "mapping", "nestedMapping") if key in item]
        if len(schemes) != 1:
            raise ManifestError("each write needs exactly one of slot, mapping, nestedMapping")
    for slot in raw.get("hazardSlots", []):
        if not isinstance(slot, (int, str)):
            raise ManifestError("hazardSlots must be integers or hex strings")

    if "setupActions" in raw:
        _check_path(raw["setupActions"], "setupActions", extra, True)
    actions = raw.get("adminActions", [])
    if actions and not isinstance(actions, list):
        raise ManifestError("adminActions must be a list")
    seen_actions: set[str] = set()
    for index, action in enumerate(actions or []):
        if not isinstance(action, dict) or not isinstance(action.get("id"), str) or not action["id"]:
            raise ManifestError("each admin action needs an id")
        if action["id"] in seen_actions:
            raise ManifestError(f"admin action id {action['id']} is repeated")
        seen_actions.add(action["id"])
        _check_path(action, f"adminActions[{index}]", extra, True)
        when = action.get("when", "before")
        if when not in {"before", "during-delay"}:
            raise ManifestError("admin action when must be before or during-delay")
    joints = raw.get("jointPaths", [])
    if joints and not isinstance(joints, list):
        raise ManifestError("jointPaths must be a list")
    for index, path in enumerate(joints or []):
        _check_path(path, f"jointPaths[{index}]", extra, True)
    stranger_steps = raw.get("strangerSteps", [])
    if stranger_steps and not isinstance(stranger_steps, list):
        raise ManifestError("strangerSteps must be a list")
    for index, step in enumerate(stranger_steps or []):
        if not isinstance(step, dict):
            raise ManifestError("each stranger step must be an object")
        via = step.get("via", "call")
        if via not in {"call", "frame"}:
            raise ManifestError("stranger step via must be call or frame")
        _check_steps([step], f"strangerSteps[{index}]", extra, False)
    replay = raw.get("replay")
    if replay is not None:
        if replay is True:
            raw["replay"] = {"digest": "chain-account-dest-nonce", "via": "next"}
        elif not isinstance(replay, dict):
            raise ManifestError("replay must be true or an object")
        else:
            digest = replay.get("digest", "chain-account-dest-nonce")
            if digest not in {"account-dest-nonce", "chain-account-dest-nonce", "chain-account-dest"}:
                raise ManifestError("replay digest is not supported")
            via = replay.get("via", "next")
            if via not in {"next", "wallet"} and via not in extra:
                raise ManifestError(f"unknown replay via {via}")
    if "signedDigest" in raw and raw["signedDigest"] not in {
        "account-dest-nonce",
        "chain-account-dest-nonce",
        "chain-account-dest",
    }:
        raise ManifestError("signedDigest is not supported")
    return raw


def resolve_path(manifest: dict, value: str) -> Path:
    candidate = Path(value)
    if candidate.is_absolute():
        return candidate
    beside = Path(manifest["_path"]).resolve().parent / candidate
    if beside.exists():
        return beside
    root = Path(__file__).resolve().parents[1] / candidate
    return root
