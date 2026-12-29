/// Adapted claim reader for the pinned EIP-8141 HASCLAIM form.
/// This file is not the published ClaimReader.yul.
///
/// The published reader calls HASCLAIM with the verifier, key, and message as
/// stack words, and replaces a zero message with TXPARAM(0x08). The pinned
/// EIP-8141 HASCLAIM takes a memory slice: HASCLAIM(verifier, offset, length).
/// On the pinned VM, TXPARAM(0x08) is undefined.
///
/// This adapted reader keeps the same 84-byte input and the same 32-byte answer.
/// It writes verifier(20) || key(32) || message(32) to memory and calls
/// HASCLAIM(verifier, 0, 66). A zero message stays zero, which the pinned claim
/// encoding treats as the current transaction.
///
/// Input:  verifier (20 bytes) || key (32 bytes) || message (32 bytes)
/// Answer: one word, 1 if a proof frame of the current transaction proves the claim, and 0 otherwise.
object "ClaimReader" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            if iszero(eq(calldatasize(), 84)) { revert(0, 0) }
            let verifier := shr(96, calldataload(0))
            let key := calldataload(20)
            let message := calldataload(52)
            mstore(0, shl(240, 0x2020))
            mstore(2, key)
            mstore(34, message)
            mstore(0, verbatim_3i_1o(hex"b4", verifier, 0, 66))
            return(0, 32)
        }
    }
}
