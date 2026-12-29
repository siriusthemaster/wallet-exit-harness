object "StopWallet" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {
      // Holds code, and gives the owner no way to move ETH or tokens.
      stop()
    }
  }
}
