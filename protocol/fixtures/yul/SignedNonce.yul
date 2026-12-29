object "SignedNonce" {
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
      case 0x5c36b186 { return(0, 0) }
      case 0xb42652e9 {
        if iszero(eq(caller(), address())) { revert(0, 0) }
        verbatim_1i_0o(hex"a7", calldataload(4))
      }
      case 0x74f6f2af {
        if lt(calldatasize(), 132) { revert(0, 0) }
        let dest := calldataload(4)
        let v := calldataload(36)
        let r := calldataload(68)
        let s := calldataload(100)
        let nonce := sload(1)
        
        mstore(0, chainid())
        mstore(32, address())
        mstore(64, dest)
        mstore(96, nonce)
        let digest := keccak256(0, 128)

        mstore(0, digest)
        mstore(32, v)
        mstore(64, r)
        mstore(96, s)
        verbatim_2i_0o(hex"a5", keccak256(0, 128), 1)
        if iszero(staticcall(gas(), 1, 0, 128, 0, 32)) { revert(0, 0) }
        if iszero(eq(mload(0), sload(0))) { revert(0, 0) }
        sstore(1, add(nonce, 1))
        verbatim_1i_0o(hex"a7", dest)
      }
      default { revert(0, 0) }

    }
  }
}
