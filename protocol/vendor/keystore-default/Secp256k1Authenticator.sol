// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

import {Claims} from "./Claims.sol";
import {IAuthenticator} from "./IAuthenticator.sol";

/// secp256k1 keys. `data` is the address of the key, 20 bytes. The signature is in a proof frame of the transaction,
/// and the protocol has checked it. The id of a key is its address, padded to 32 bytes. That is also the key in the
/// claim.
contract Secp256k1Authenticator is IAuthenticator, Claims {
    /// SECP256K1_VERIFIER of EIP-8141.
    address private constant VERIFIER = address(0x81a1);

    constructor(address claims) Claims(claims) {}

    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id) {
        // A zero message would ask about the transaction. That is the other function.
        return hash == 0 ? bytes32(0) : _signer(data, hash);
    }

    function authenticateTransaction(bytes calldata data) external view returns (bytes32 id) {
        return _signer(data, 0);
    }

    function _signer(bytes calldata data, bytes32 message) private view returns (bytes32 id) {
        if (data.length != 20) return 0;
        bytes32 key = bytes32(uint256(uint160(bytes20(data))));
        if (_proven(VERIFIER, key, message)) id = key;
    }
}
