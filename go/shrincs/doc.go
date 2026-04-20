// Package shrincs is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package shrincs implements the SHRINCS composite signature scheme
// (§B.3) from Kudinov & Nick, "Hash-based Signature Schemes for
// Bitcoin" (IACR eprint 2025/2203, Revision 2025-12-05). A single
// public key binds two independent hash-based signature sub-keys:
//
//   - a stateful unbalanced-XMSS (UXMSS) primary, whose WOTS+C leaves
//     are shaped so early-leaf signatures are small (~324 bytes at
//     paper params);
//   - a stateless SPHINCS+ (W+C P+FP) fallback at the paper's q_s=2^40
//     geometry (~4 KB).
//
// The signer emits the UXMSS path whenever its body would be strictly
// smaller than the SPHINCS+ body; otherwise it falls back. A verifier
// dispatches on body length alone — there is no wire tag.
//
// Message input convention: callers pass an arbitrary-length `msg`.
// The UXMSS primary uses WOTS+C with M = 9 bytes, so the implementation
// internally hashes `msg` to a 9-byte domain-separated digest via
// SHA-256 truncation before signing. Paper §B.3 does not pin a hash
// at this point; §7 (XMSS context) simply calls for a randomized
// hash of the message. Callers SHOULD feed an already-domain-separated
// sighash (e.g. a transaction commitment) so the internal truncation
// never narrows security. The SPHINCS+ fallback binds `msg` verbatim
// through its own `H_msg` without pre-hashing.
//
// Parameter set (paper / on-chain):
//
//	N              16 bytes
//	UXMSS height   8 (NumLeaves = 256)
//	WOTS+C         (n=16, m=9, w=16, z=0, S=135, rBits=32)  → 18 chains, 292 B
//	SPHINCS+       (H=40, D=5, K=11, ALog2=14, w=256, S=2040, MMax=118)
//	Public key     32 bytes = PKSeed (16) || H(stateful_root || stateless_root) (16)
//
// Key types:
//
//	StatefulKey   — primary single-device holder; drives both paths and
//	                persists a UXMSS counter through a StateIO hook.
//	RestoredKey   — seed-rebuilt key with no trusted state; its Sign
//	                entrypoint only reaches the SPHINCS+ fallback.
//	                Compile-time enforcement: there is no method on
//	                RestoredKey that can reach the stateful path.
//
// See `NewStatefulKey`, `Restore`, and `Verify` for the entry points.
package shrincs
