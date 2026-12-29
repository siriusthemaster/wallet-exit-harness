object "SafeDefault" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // Owner exit writes the EIP-8141 key, then delegates to DEFAULT_ACCOUNT.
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
      let slot := 0x4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500
      mstore(0, shl(96, 0x81a1))
      mstore8(20, 32)
      sstore(slot, mload(0))
      sstore(add(slot, 1), shl(88, address()))
      verbatim_1i_0o(hex"a7", 0x8141)
    }
  }
}
