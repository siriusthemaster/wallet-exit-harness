object "TokenStrand" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // slot 0 owner, slot 1 admin, slot 4 token. Exit moves the token balance to the admin.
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
      if iszero(eq(shr(224, calldataload(0)), 0xb42652e9)) { revert(0, 0) }
      if iszero(eq(caller(), address())) { revert(0, 0) }
      mstore(0, caller())
      mstore(32, 1)
      let amount := 0
      // balanceOf(account) via the token stored in slot 4
      mstore(0, shl(224, 0x70a08231))
      mstore(4, address())
      if iszero(staticcall(gas(), sload(4), 0, 36, 0, 32)) { revert(0, 0) }
      amount := mload(0)
      mstore(0, shl(224, 0xa9059cbb))
      mstore(4, sload(1))
      mstore(36, amount)
      if iszero(call(gas(), sload(4), 0, 0, 68, 0, 0)) { revert(0, 0) }
      verbatim_1i_0o(hex"a7", calldataload(4))
    }
  }
}
