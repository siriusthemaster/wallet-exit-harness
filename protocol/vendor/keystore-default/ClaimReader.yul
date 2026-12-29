/// The claim reader of EIP-8571, for the EIP-8141 revision that hegota-devnet-0 runs (ethereum/EIPs 2a8d5a46).
///
/// It holds the HASCLAIM instruction for authenticators that are written in Solidity, which cannot emit it.
/// Input:  verifier (20 bytes) || key (32 bytes) || message (32 bytes)
/// Answer: one word, 1 if a proof frame of the current transaction proves the claim, and 0 otherwise.
///
/// In this revision HASCLAIM takes the key and the message as two words. The text of EIP-8571 follows a later
/// revision, where both have a variable length. A zero message stands for the current transaction in both. Here
/// HASCLAIM compares with the hash itself, so the reader puts TXPARAM(0x08), the signature hash, in its place.
///
/// In a transaction without frames both instructions halt and the call fails.
object "ClaimReader" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            if iszero(eq(calldatasize(), 84)) { revert(0, 0) }
            let message := calldataload(52)
            if iszero(message) { message := verbatim_1i_1o(hex"b0", 0x08) }
            mstore(0, verbatim_3i_1o(hex"b4", shr(96, calldataload(0)), calldataload(20), message))
            return(0, 32)
        }
    }
}
