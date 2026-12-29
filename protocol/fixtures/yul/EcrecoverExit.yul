object "EcrecoverExit" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // Relayer exit checks the owner with ecrecover and never vouches.
      // On this fork, ecrecover returns empty for an 0xef0101 account.
      // A frame ping is a separate owner action that can succeed.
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
      switch shr(224, calldataload(0))
      case 0x74f6f2af {
        if lt(calldatasize(), 132) { revert(0, 0) }
        let dest := calldataload(4)
        let v := calldataload(36)
        let r := calldataload(68)
        let s := calldataload(100)
        let nonce := sload(1)
        mstore(0, address())
        mstore(32, dest)
        mstore(64, nonce)
        let digest := keccak256(0, 96)
        mstore(0, digest)
        mstore(32, v)
        mstore(64, r)
        mstore(96, s)
        if iszero(staticcall(gas(), 1, 0, 128, 0, 32)) { revert(0, 0) }
        if iszero(eq(mload(0), sload(0))) { revert(0, 0) }
        sstore(1, add(nonce, 1))
        verbatim_1i_0o(hex"a7", dest)
      }
      default { revert(0, 0) }
    }
  }
}
