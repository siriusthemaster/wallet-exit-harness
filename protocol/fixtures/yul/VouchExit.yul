object "VouchExit" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // Relayer exit vouches for the owner signature, then checks ecrecover.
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
        let vouchKey := keccak256(0, 128)
        verbatim_2i_0o(hex"a5", vouchKey, 1)
        if iszero(staticcall(gas(), 1, 0, 128, 0, 32)) { revert(0, 0) }
        if iszero(eq(mload(0), sload(0))) { revert(0, 0) }
        sstore(1, add(nonce, 1))
        verbatim_1i_0o(hex"a7", dest)
      }
      default { revert(0, 0) }
    }
  }
}
