// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

interface IAuthenticator {
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id);
    function authenticateTransaction(bytes calldata data) external view returns (bytes32 id);
}
