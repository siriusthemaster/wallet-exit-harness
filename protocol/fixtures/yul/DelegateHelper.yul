object "DelegateHelper" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // DELEGATECALL target. SETSELFDELEGATE ends the helper frame.
      verbatim_1i_0o(hex"a7", calldataload(4))
    }
  }
}
