# Wallet exit harness

This harness checks whether the owner of an EIP-7851 account can leave the current wallet using only the owner keys.

It runs the wallet on the pinned Hegota reference implementation and reports one class:

- `exit_with_owner_keys`: the owner can leave alone.
- `exit_only_with_admin`: the owner can leave only with an admin, or an admin can take that exit away.
- `not_found_by_this_harness`: the control action worked, and the declared paths did not produce a usable exit.
- `inconclusive`: the harness could not judge the exit.

## Run it

From a clean checkout:

```bash
./check.sh
```

That command installs the pinned packages and compilers, runs every fixture, and runs the unit tests. The suite report is `reports/suite.json`.

Check one wallet:

```bash
./check.sh protocol/example-wallet.json
```

The report is `reports/one.json`. A second argument sets another output path.

Supported hosts are Linux x86_64 and macOS. Setup downloads the official solc builds for linux-amd64, or the official macosx-amd64 builds on macOS. Those macOS binaries are universal and run on Intel and Apple Silicon. Other hosts need `WALLET_EXIT_SOLC_028` and `WALLET_EXIT_SOLC_039` set to official binaries whose sha256 matches a pinned build.

## Add your own wallet

Write a JSON manifest. Do not edit the harness.

The manifest names the wallet runtime, the storage to write, a control action, and the owner steps. It can also declare admin actions, setup actions, stranger entry points, and a replay probe. `protocol/fixtures/manifests/22-pause-block.json` declares an admin pause. `protocol/fixtures/manifests/38-replay-no-nonce.json` declares a replay probe.

```json
{
  "id": "example-wallet",
  "runtimeFile": "fixtures/public/open-exit.runtime.hex",
  "storage": [{"slot": "0x0", "value": "owner"}],
  "control": {"auth": "frame-claim", "steps": [{"data": "0xb42652e9{{next}}"}]},
  "owner": {"auth": "frame-claim", "steps": [{"data": "0xb42652e9{{next}}"}]}
}
```

`{{next}}` is the recovery wallet. Other names are `{{owner}}`, `{{admin}}`, `{{stranger}}`, `{{account}}`, `{{wallet}}`, `{{token}}`, `{{hook}}`, `{{stop}}`, `{{empty}}`, `{{sink}}`, and `{{helper}}`. A deploy id works the same way. Add `:address` for the 20-byte form.

Without an `expected` block, exit code 0 means a clean owner exit. Exit code 1 means the wallet missed that bar. Exit code 2 means the manifest or the harness failed. Exit code 3 means `inconclusive`.

## What it also records

- `delayed_exit`: the owner exit needs a later transaction.
- `strands_funds`: ETH or the harness token left the account beyond the fee, or the owner could not move what remained.
- `dangerous_storage`: the account landed on the default account without a key the owner can prove.
- `leftover_storage`: a declared hazard slot, or the default-account key, remained.
- `unusable_delegate`: the new delegate cannot run for the account.
- `stranger_can_redelegate`: a submitter without the owner key changed the delegate.
- `replayed_authorization`: an earlier signed exit still changed the delegate after the owner returned to the same wallet.
- `unauthorized_funds`: a stranger or replay probe moved ETH or the harness token.

A usable exit means the account ends on a delegate with executable code, or on the default account with the owner key, and the owner can then set a further delegate. Clearing an `0xef0101` account is not a usable exit. That account cannot become a plain EOA again.

The fee paid by the account is not stranded value. A relayer-paid call is not charged to the account.

Plain EIP-7702 is outside this check. On EIP-7702 the original key can sign a new authorization.

On 23 Dec 2026, Vitalik Buterin wrote that re-delegation logic is chosen by and lives in the wallet code: https://x.com/VitalikButerin/status/2135664002202300742

## Execution

The harness uses `ethereum/execution-specs` at commit `8f251b1893d798e4477fd5ffabb50683e4307d87`, fork module `ethereum.forks.bogota`. That module executes `SETSELFDELEGATE` (`0xA7`), `0xef0101` delegation, and EIP-8141 frame transactions.

This is a local state transition. It is not a public network.

The pinned reference commit is from 22 Dec 2026. The pinned EIP-8141 text is from 24 Dec 2026 and adds a public-mempool deploy frame that requires EIP-7997. The pinned fork has no EIP-7997 factory. This harness does not admit transactions through a public mempool and does not birth accounts through a deploy frame, so that later mempool rule does not change the exit results measured here. The later EIP-7851 note about `DEFAULT_ACCOUNT` matches the pinned fork: a non-proof frame on `0xef0101 || DEFAULT_ACCOUNT` runs the default code.

After `0xef0101`, the original key cannot originate a transaction. The owner authorizes an exit by a frame-transaction claim, or by a signature that the wallet checks.

## ecrecover and vouch

EIP-7851 does not change `ecrecover`. The pinned Hegota fork implements EIP-8151 and EIP-8565. The fixture `ecrecover-exit` reverts on that fork. The fixture `vouch-exit` succeeds after `VOUCH`. A chain with EIP-7851 and EIP-8141 but without EIP-8151 would still return the recovered address.

## Pinned specs

See `protocol/specs/pinned.json`. Rechecked on 2026-12-29.

- EIP-7851 file commit `7463adec676072d84df0512f6455e9917b2f6664`.
- EIP-8141 file commit `ab15ef231550cb202792fa99e16e821ba10fbc7b`.
- EIP-8151 and EIP-8565 file commit `70b153fe0fa9a472de8debaaa8e1b0cf83fc1c12`.
- ethereum/EIPs master at this recheck: `4025507e45f00e43fb143fda7f1dd3c7d8ba8981`. That master commit does not change the pinned 7851 or 8141 files.
- ethereum/execution-specs branch `devnets/hegota/1` HEAD: `8f251b1893d798e4477fd5ffabb50683e4307d87`.

Open pull requests that were not applied. Heads rechecked on 2026-12-29:

- 13032, draft, head `a4c655f47c97a327432996baa8dbb970b343d5dc`, would change the vouch-exit result.
- 12938, open, head `e97160bf3f2d945f63104000f68ee64d21ac444c`, would not give an `0xef0101` account an exit.
- 13025, draft, head `c58d88815daa4f0ed70a83a0715b2cdd0e808842`, would change the protocol default-account checks.
- 12803, draft, head `1fcf06d00f37d7731d535841bb494d9f71c38905`, would change default-account key checks if it replaced the current pin.
- 13002, draft, head `5768f35b0a4a7aa9e0041272c8fe6e225c89387f`, would replace the 23-byte `0xef0101` indicator and `SETSELFDELEGATE`.

## Fixtures

The suite covers owner exit, admin-only exit, no exit, delayed exit, stranger redelegation, stranded funds, default-account exits, ecrecover, vouch, rollback, leftover storage, and a reentrant hook.

It also covers admin pause and unpause, two approvals, a 259200 second delay, admin cancellation, an implementation swap, admin rotation and renounce, repeated migration, residual storage, initialization, signed-exit replay, a siphoning hook, and an exit that hits an opcode the pinned VM rejects.

The protocol default account is included, keyed and unkeyed. The keystore case compiles an adapted reader for the pinned `HASCLAIM` form. The published `ClaimReader.yul` is kept and is not compiled.

## What proofs and tests do not cover

- `not_found_by_this_harness` means the declared paths did not produce a usable exit. A wallet can hide an exit behind an entry point the manifest does not name.
- `inconclusive` means the harness did not judge an exit. A failed control, a failed setup action, or an exit that executed an undefined opcode all use that class. The report names the opcode that ran.
- `0xfe` is the designated `INVALID` opcode. An exit that executes it is a normal failure, even when the pinned VM raises `InvalidOpcode`. A `0xfe` byte in compiler metadata is not an executed opcode.
- The harness calls the steps in the manifest, the declared admin and stranger actions, and a fixed stranger probe. It does not search arbitrary calldata.
- Specs and the reference implementation can change. The pin is the revision this run executed.
- The reference implementation lags the pinned EIP-8141 text on public-mempool deploy frames. Those rules are outside this local exit check.
- Open pull requests listed above are not applied.
- The run is local. It does not measure a public chain, a mempool, or a wallet application.
- A delayed exit is observed only for the delay written in the fixture.
- Fund checks use ETH and one harness ERC-20.
- Recovery assumes the account exits to the harness recovery wallet. That wallet reads the owner from slot 0, or from slot 10 if slot 0 does not hold the owner key.
- Leftover storage is checked for declared hazard slots and for the default-account key.
- The keystore case uses an adapted reader.
- `ecrecover` behavior follows the pinned reference fork, including EIP-8151 and EIP-8565.
- The harness does not prove that a usable next wallet is safe.

## License

MIT. See `LICENSE`. Vendored sources keep the licenses recorded in `protocol/vendor`.
