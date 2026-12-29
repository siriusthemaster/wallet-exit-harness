object "StrangerExit" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // VERIFY approves with no claim. Any submitter can redelegate.
      if iszero(calldatasize()) {
        let idx := verbatim_1i_1o(hex"b0", 0x0a)
        let mode := verbatim_2i_1o(hex"b3", idx, 0x02)
        if iszero(eq(mode, 1)) { revert(0, 0) }
        verbatim_3i_0o(hex"aa", 0, 0, 3)
      }
      if iszero(eq(shr(224, calldataload(0)), 0xb42652e9)) { revert(0, 0) }
      if iszero(eq(caller(), address())) { revert(0, 0) }
      verbatim_1i_0o(hex"a7", calldataload(4))
    }
  }
}
