object "RevertAfterDelegate" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // SETSELFDELEGATE ends its own frame, so the wallet delegatecalls a helper
      // and then reverts. The pending indicator must roll back with the frame.
      // A ping succeeds and does not change the delegate.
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
      if eq(shr(224, calldataload(0)), 0x12345678) { return(0, 0) }
      if iszero(eq(shr(224, calldataload(0)), 0xb42652e9)) { revert(0, 0) }
      if iszero(eq(caller(), address())) { revert(0, 0) }
      calldatacopy(0, 0, calldatasize())
      pop(delegatecall(gas(), sload(6), 0, calldatasize(), 0, 0))
      revert(0, 0)
    }
  }
}
