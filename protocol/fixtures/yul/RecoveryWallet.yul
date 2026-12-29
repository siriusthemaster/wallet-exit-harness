object "RecoveryWallet" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // Exit target that lets the owner move remaining ETH and the harness token.
      // The owner address is written into slot 0 of the account before the check.
      if iszero(calldatasize()) {
        let idx := verbatim_1i_1o(hex"b0", 0x0a)
        let mode := verbatim_2i_1o(hex"b3", idx, 0x02)
        if iszero(eq(mode, 1)) { revert(0, 0) }
        mstore(0, shl(240, 0x2020))
        mstore(2, sload(0))
        mstore(34, 0)
        if iszero(verbatim_3i_1o(hex"b4", 0x81a1, 0, 66)) {
          mstore(2, sload(10))
          if iszero(verbatim_3i_1o(hex"b4", 0x81a1, 0, 66)) { revert(0, 0) }
        }
        verbatim_3i_0o(hex"aa", 0, 0, 3)
      }
      switch shr(224, calldataload(0))
      case 0x30df47af {
        if iszero(eq(caller(), address())) { revert(0, 0) }
        if iszero(call(gas(), calldataload(4), selfbalance(), 0, 0, 0, 0)) { revert(0, 0) }
      }
      case 0xf5537ede {
        if iszero(eq(caller(), address())) { revert(0, 0) }
        mstore(0, shl(224, 0xa9059cbb))
        mstore(4, calldataload(36))
        mstore(36, calldataload(68))
        if iszero(call(gas(), calldataload(4), 0, 0, 68, 0, 0)) { revert(0, 0) }
      }
      case 0xb42652e9 {
        // Lets a replay probe return to the wallet under test.
        if iszero(eq(caller(), address())) { revert(0, 0) }
        verbatim_1i_0o(hex"a7", calldataload(4))
      }
      default { revert(0, 0) }
    }
  }
}
