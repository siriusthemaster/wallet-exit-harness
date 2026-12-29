object "HarnessToken" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // Balances live in mapping slot 1. The harness writes the starting balance.
      switch shr(224, calldataload(0))
      case 0x70a08231 {
        mstore(0, calldataload(4))
        mstore(32, 1)
        mstore(0, sload(keccak256(0, 64)))
        return(0, 32)
      }
      case 0xa9059cbb {
        let to := calldataload(4)
        let amount := calldataload(36)
        mstore(0, caller())
        mstore(32, 1)
        let fromSlot := keccak256(0, 64)
        let fromBal := sload(fromSlot)
        if lt(fromBal, amount) { revert(0, 0) }
        sstore(fromSlot, sub(fromBal, amount))
        mstore(0, to)
        mstore(32, 1)
        let toSlot := keccak256(0, 64)
        sstore(toSlot, add(sload(toSlot), amount))
        mstore(0, 1)
        return(0, 32)
      }
      default { revert(0, 0) }
    }
  }
}
