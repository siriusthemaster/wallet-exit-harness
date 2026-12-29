object "ReenterHook" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // Tries to redelegate the caller during the exit. The exit requires caller == address.
      mstore(0, shl(224, 0xb42652e9))
      mstore(4, 0x1234)
      pop(call(gas(), caller(), 0, 0, 36, 0, 0))
      sstore(0, 1)
    }
  }
}
