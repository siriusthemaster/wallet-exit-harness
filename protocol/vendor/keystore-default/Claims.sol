// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

/// Asks the claim reader whether a proof frame of the current transaction proves a claim.
abstract contract Claims {
    /// The gas of one call to the claim reader. In a transaction without frames the call halts and uses all of it.
    uint256 private constant CLAIM_GAS = 5000;

    address private immutable _claims;

    constructor(address claims) {
        _claims = claims;
    }

    /// `message` zero stands for the current transaction. A call that fails is no claim.
    function _proven(address verifier, bytes32 key, bytes32 message) internal view returns (bool) {
        (bool ok, bytes memory answer) =
            _claims.staticcall{gas: CLAIM_GAS}(abi.encodePacked(verifier, key, message));
        return ok && answer.length == 32 && uint256(bytes32(answer)) == 1;
    }
}
