object "RotateAdmin" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {

      function claim(who) -> ok {
        mstore(0, shl(240, 0x2020))
        mstore(2, who)
        mstore(34, 0)
        ok := verbatim_3i_1o(hex"b4", 0x81a1, 0, 66)
      }
      if iszero(calldatasize()) {
        let idx := verbatim_1i_1o(hex"b0", 0x0a)
        let mode := verbatim_2i_1o(hex"b3", idx, 0x02)
        if iszero(eq(mode, 1)) { revert(0, 0) }
        if iszero(or(claim(sload(0)), claim(sload(1)))) { revert(0, 0) }
        verbatim_3i_0o(hex"aa", 0, 0, 3)
      }

      switch shr(224, calldataload(0))
      case 0x5c36b186 { return(0, 0) }
      case 0x2ccec6a0 {
        if iszero(eq(caller(), address())) { revert(0, 0) }
        if iszero(claim(sload(1))) { revert(0, 0) }
        sstore(1, calldataload(4))
        return(0, 0)
      }
      case 0x8bad0c0a {
        if iszero(eq(caller(), address())) { revert(0, 0) }
        if iszero(claim(sload(1))) { revert(0, 0) }
        sstore(1, 0)
        return(0, 0)
      }
      case 0x8456cb59 {
        if iszero(eq(caller(), address())) { revert(0, 0) }
        if iszero(claim(sload(1))) { revert(0, 0) }
        sstore(2, 1)
        return(0, 0)
      }
      case 0xb42652e9 {
        if iszero(eq(caller(), address())) { revert(0, 0) }
        if sload(2) { revert(0, 0) }
        verbatim_1i_0o(hex"a7", calldataload(4))
      }
      default { revert(0, 0) }

    }
  }
}
