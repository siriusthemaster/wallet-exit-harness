object "ResetWallet" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {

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

      switch shr(224, calldataload(0))
      case 0xd826f88f {
        if iszero(eq(caller(), address())) { revert(0, 0) }
        sstore(1, 0)
        return(0, 0)
      }
      case 0xb42652e9 {
        if iszero(eq(caller(), address())) { revert(0, 0) }
        verbatim_1i_0o(hex"a7", calldataload(4))
      }
      default { revert(0, 0) }

    }
  }
}
